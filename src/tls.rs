//! TLS for the server (DESIGN.md section 4.8): rustls with the aws-lc-rs
//! provider, from a certificate chain and key in PEM files, and `make-cert`
//! for a server without a public certificate: a private CA and a server
//! certificate signed by it, which clients trust by `ca_file` alone.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>> {
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("reading {}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("the certificate and key do not make a TLS configuration")?;
    Ok(Arc::new(config))
}

/// Writes `ca.pem` (for clients), `ca-key.pem`, `cert.pem` and `key.pem`
/// (for `serve`) into `dir`; keys are readable by their owner alone. The
/// server certificate names `names`: host names or IP addresses.
pub fn make_certs(dir: &Path, names: &[String]) -> Result<()> {
    anyhow::ensure!(!names.is_empty(), "name at least one host name or address the server is reached by");
    std::fs::create_dir_all(dir)?;
    let ca_key = rcgen::KeyPair::generate()?;
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new())?;
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
    ca.distinguished_name.push(rcgen::DnType::CommonName, "drivesync-server private CA");
    let ca_cert = ca.self_signed(&ca_key)?;
    let key = rcgen::KeyPair::generate()?;
    let mut leaf = rcgen::CertificateParams::new(names.to_vec())?;
    leaf.distinguished_name.push(rcgen::DnType::CommonName, names[0].clone());
    // RFC 5280 section 4.2.1.1: a CA's certificates carry the Authority Key
    // Identifier. Python 3.13 and later verify strictly by default and
    // refuse a chain without it.
    leaf.use_authority_key_identifier_extension = true;
    let cert = leaf.signed_by(&key, &rcgen::Issuer::from_params(&ca, &ca_key))?;
    write(dir, "ca.pem", &pem("CERTIFICATE", ca_cert.der()), 0o644)?;
    write(dir, "ca-key.pem", &pem("PRIVATE KEY", &ca_key.serialize_der()), 0o600)?;
    write(dir, "cert.pem", &pem("CERTIFICATE", cert.der()), 0o644)?;
    write(dir, "key.pem", &pem("PRIVATE KEY", &key.serialize_der()), 0o600)?;
    Ok(())
}

/// RFC 7468 text: base64 of the DER bytes in lines of 64 characters between
/// the label's BEGIN and END lines.
fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn write(dir: &Path, name: &str, text: &str, mode: u32) -> Result<()> {
    let path = dir.join(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_certificates_load_and_name_the_hosts() {
        let dir = tempfile::tempdir().unwrap();
        make_certs(dir.path(), &["127.0.0.1".into(), "localhost".into()]).unwrap();
        server_config(&dir.path().join("cert.pem"), &dir.path().join("key.pem")).unwrap();
        let ca = CertificateDer::pem_file_iter(dir.path().join("ca.pem")).unwrap().count();
        assert_eq!(ca, 1);
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("key.pem")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the key is its owner's alone");
        assert!(make_certs(dir.path(), &["x".into()]).is_err(), "never overwrites");
        // The Authority Key Identifier's OID, 2.5.29.35, in DER.
        let leaf = CertificateDer::from_pem_file(dir.path().join("cert.pem")).unwrap();
        let aki = [0x06, 0x03, 0x55, 0x1d, 0x23];
        assert!(leaf.windows(aki.len()).any(|window| window == aki), "the server certificate names its CA's key");
    }
}
