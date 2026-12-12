//! `drivesync-server`: serves the part of Drive API v3 drivesync uses, and
//! creates its users (DESIGN.md section 4.8).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use drivesync_server::{Drive, http, tls};

#[derive(Parser)]
#[command(
    name = "drivesync-server",
    version,
    about = "drivesync's own server: the part of Drive API v3 drivesync uses (development build)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the API: over TLS with --tls-cert and --tls-key, and only then
    /// to other machines, since tokens travel with every request
    Serve {
        /// Where the database and the stored files live
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8090")]
        listen: SocketAddr,
        /// The certificate chain, PEM (see `make-cert`)
        #[arg(long, requires = "tls_key")]
        tls_cert: Option<PathBuf>,
        /// The certificate's private key, PEM
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        /// The address clients use, for upload sessions and links
        /// [default: the listening address]
        #[arg(long)]
        public_url: Option<String>,
    },
    /// Make a private CA and a server certificate for NAMEs (host names or
    /// IP addresses) in DIR: give clients ca.pem, and `serve` cert.pem and
    /// key.pem
    MakeCert {
        #[arg(long)]
        out: PathBuf,
        #[arg(long = "name", required = true)]
        names: Vec<String>,
    },
    /// Create a user with an empty My Drive and print a token for it, once
    AddUser {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        email: String,
    },
    /// Print another token for a user, once
    NewToken {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        email: String,
    },
    /// Set a user's password for signing in (`drivesync --server URL auth`),
    /// read from standard input's first line, never from the command line;
    /// signs the user out of sign-ins made with the old one
    SetPassword {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        email: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("drivesync-server: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve {
            data,
            listen,
            tls_cert,
            tls_key,
            public_url,
        } => {
            let tls = match (&tls_cert, &tls_key) {
                (Some(cert), Some(key)) => Some(tls::server_config(cert, key)?),
                _ => None,
            };
            if tls.is_none() && !listen.ip().is_loopback() {
                bail!(
                    "{listen} is reachable from other machines: serve it over TLS (--tls-cert and --tls-key; \
                     `make-cert` makes them), since every request carries a token"
                );
            }
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let address = listener.local_addr()?;
            let scheme = if tls.is_some() { "https" } else { "http" };
            let public = match public_url {
                Some(url) => url,
                None if address.ip().is_unspecified() => {
                    bail!("{address} listens on every interface: say which address clients use with --public-url")
                }
                None => format!("{scheme}://{address}"),
            };
            let drive = Arc::new(Drive::open(&data, &public)?);
            eprintln!("drivesync-server: serving {} at {public} ({scheme} on {address})", data.display());
            // SIGTERM is how systemd stops a service; Ctrl+C a terminal.
            // Each request commits in one SQLite transaction, so stopping
            // between requests loses nothing, and an upload session resumes.
            let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            tokio::select! {
                served = http::serve(listener, drive, tls) => served?,
                stop = tokio::signal::ctrl_c() => stop?,
                _ = terminate.recv() => {}
            }
            eprintln!("drivesync-server: stopped");
            Ok(())
        }
        Command::AddUser { data, email } => {
            let token = Drive::open(&data, "http://127.0.0.1")?.add_user(&email)?;
            println!("{token}");
            Ok(())
        }
        Command::NewToken { data, email } => {
            let token = Drive::open(&data, "http://127.0.0.1")?.new_token(&email)?;
            println!("{token}");
            Ok(())
        }
        Command::SetPassword { data, email } => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            let password = line.strip_suffix('\n').unwrap_or(&line);
            let password = password.strip_suffix('\r').unwrap_or(password);
            Drive::open(&data, "http://127.0.0.1")?.set_password(&email, password)?;
            eprintln!("drivesync-server: {email} signs in with the new password; earlier sign-ins are revoked");
            Ok(())
        }
        Command::MakeCert { out, names } => {
            tls::make_certs(&out, &names)?;
            println!(
                "Wrote {0}/ca.pem for clients (`ca_file`), and {0}/cert.pem and {0}/key.pem for `serve`.",
                out.display()
            );
            Ok(())
        }
    }
}
