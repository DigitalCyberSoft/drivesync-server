//! Sign-in (DESIGN.md section 4.8): the server is its own OAuth 2.0
//! authorization server for installed apps, at the paths Google uses:
//! `/o/oauth2/v2/auth` (a sign-in page), `/token` (RFC 6749 sections 4.1.3
//! and 6) and `/revoke` (RFC 7009), described at
//! `/.well-known/oauth-authorization-server` (RFC 8414).
//!
//! An authorization needs PKCE with S256 (RFC 7636) and a loopback redirect
//! (RFC 8252 section 7.3), so a code only ever reaches the user's own
//! machine; with no client registration, any client ID is accepted and the
//! code, its tokens and its refresh are bound to it. A code lives ten
//! minutes and works once; a second use is refused and revokes what the
//! first issued (RFC 6749 section 4.1.2). Access tokens live an hour;
//! refresh tokens until revoked or the password changes. Passwords are kept
//! as PBKDF2-HMAC-SHA256 with 600,000 iterations (OWASP's Password Storage
//! Cheat Sheet: "PBKDF2-HMAC-SHA256: 600,000 iterations (recommended)") and
//! a random 16-byte salt each; codes and tokens as their SHA-256, so the
//! database alone signs nobody in.

use std::collections::HashMap;
use std::num::NonZeroU32;

use aws_lc_rs::pbkdf2;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::drive::{Drive, DriveError, Result, User, now_ms, random_text, token_hash};

/// The one scope served: the user's whole Drive, by Google's name for it.
pub const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive";
const ITERATIONS: u32 = 600_000;
const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;
/// RFC 6749 section 4.1.2: "A maximum authorization code lifetime of 10
/// minutes is RECOMMENDED."
const CODE_LIFETIME_MS: i64 = 10 * 60 * 1000;
const ACCESS_LIFETIME_S: i64 = 3600;
pub const MIN_PASSWORD_CHARS: usize = 8;
/// Google's guide ("Refresh token expiration"): a refresh token stops
/// working when it "has not been used for six months"; RFC 9700 section
/// 4.14.2: refresh tokens "SHOULD expire if the client has been inactive
/// for some time". Six months, as 180 days.
const UNUSED_LIMIT_MS: i64 = 180 * 24 * 3600 * 1000;
/// Google's guide: "a limit of 100 refresh tokens per Google Account per
/// OAuth 2.0 client ID. If the limit is reached, creating a new refresh
/// token automatically invalidates the oldest refresh token".
const GRANTS_PER_CLIENT: i64 = 100;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS passwords (
    user INTEGER PRIMARY KEY REFERENCES users(id),
    salt BLOB NOT NULL,
    hash BLOB NOT NULL,
    iterations INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS codes (
    hash TEXT PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id),
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    challenge TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_ms INTEGER NOT NULL,
    grant_hash TEXT
);
CREATE TABLE IF NOT EXISTS grants (
    hash TEXT PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id),
    client_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    hash TEXT PRIMARY KEY,
    grant_hash TEXT NOT NULL,
    active INTEGER NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS refresh_tokens_grant ON refresh_tokens(grant_hash);
";

/// Adds sign-in's tables, to `tokens` (an administrator's tokens, from
/// before sign-in) an expiry and the grant a token came from, and to
/// `grants` the time of its last refresh; a column is added only when
/// missing. A grant from before rotation has its one refresh token, whose
/// hash is the grant's, recorded as its active one.
pub(crate) fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    let added = [("tokens", "expires_ms", "INTEGER"), ("tokens", "grant_hash", "TEXT"), ("grants", "used_ms", "INTEGER")];
    for (table, column, declaration) in added {
        let present = db
            .prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))?
            .exists([column])?;
        if !present {
            db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {declaration}"))?;
        }
    }
    db.execute(
        "INSERT INTO refresh_tokens (hash, grant_hash, active, created_ms)
         SELECT hash, hash, 1, created_ms FROM grants
         WHERE NOT EXISTS (SELECT 1 FROM refresh_tokens WHERE refresh_tokens.grant_hash = grants.hash)",
        [],
    )?;
    Ok(())
}

/// Ends a sign-in: its refresh tokens, spent ones included, and every
/// access token it gave.
fn revoke_grant(tx: &Transaction, grant: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM tokens WHERE grant_hash = ?1", [grant])?;
    tx.execute("DELETE FROM refresh_tokens WHERE grant_hash = ?1", [grant])?;
    tx.execute("DELETE FROM grants WHERE hash = ?1", [grant])?;
    Ok(())
}

/// A new refresh token for `grant`, the one it answers to from now on.
fn issue_refresh(tx: &Transaction, grant: &str, now: i64) -> Result<String> {
    let refresh = random_text::<32>()?;
    tx.execute(
        "INSERT INTO refresh_tokens (hash, grant_hash, active, created_ms) VALUES (?1, ?2, 1, ?3)",
        params![token_hash(&refresh), grant, now],
    )?;
    Ok(refresh)
}

/// An error of the token endpoint (RFC 6749 section 5.2).
#[derive(Debug, PartialEq, Eq)]
pub struct OAuthError {
    pub status: u16,
    pub error: &'static str,
    pub description: String,
}

impl OAuthError {
    fn new(status: u16, error: &'static str, description: impl Into<String>) -> Self {
        Self {
            status,
            error,
            description: description.into(),
        }
    }

    fn grant(description: impl Into<String>) -> Self {
        Self::new(400, "invalid_grant", description)
    }

    pub fn request(description: impl Into<String>) -> Self {
        Self::new(400, "invalid_request", description)
    }

    pub fn unsupported_grant(grant_type: &str) -> Self {
        Self::new(400, "unsupported_grant_type", format!("grant_type {grant_type} is not served"))
    }

    pub fn to_json(&self) -> Value {
        json!({ "error": self.error, "error_description": self.description })
    }
}

/// A failure of the server itself. Section 5.2's list has no code for that,
/// so this borrows the authorization endpoint's `server_error` (section
/// 4.1.2.1) with HTTP 500.
impl From<DriveError> for OAuthError {
    fn from(error: DriveError) -> Self {
        Self::new(500, "server_error", error.message)
    }
}

/// What the token endpoint gives (RFC 6749 section 5.1).
#[derive(Debug)]
pub struct Issued {
    pub access_token: String,
    /// A new one with every code redeemed and every refresh (RFC 9700
    /// section 4.14.2, rotation).
    pub refresh_token: Option<String>,
    pub scope: String,
}

impl Issued {
    pub fn to_json(&self) -> Value {
        let mut value = json!({
            "access_token": self.access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_LIFETIME_S - 1,
            "scope": self.scope,
        });
        if let Some(refresh) = &self.refresh_token {
            value["refresh_token"] = Value::from(refresh.clone());
        }
        value
    }
}

/// RFC 7636 section 4.1: 43 to 128 of the unreserved characters; section
/// 4.6: the challenge is BASE64URL-ENCODE(SHA256(ASCII(code_verifier))).
fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    let unreserved = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~');
    (43..=128).contains(&verifier.len())
        && verifier.chars().all(unreserved)
        && URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) == challenge
}

fn issue_access(tx: &Transaction, user: i64, grant: &str) -> Result<String> {
    let access = random_text::<32>()?;
    let now = now_ms();
    tx.execute(
        "INSERT INTO tokens (hash, user, created_ms, expires_ms, grant_hash) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![token_hash(&access), user, now, now + ACCESS_LIFETIME_S * 1000, grant],
    )?;
    // Expired ones go as new ones are made.
    tx.execute("DELETE FROM tokens WHERE expires_ms IS NOT NULL AND expires_ms <= ?1", [now])?;
    Ok(access)
}

impl Drive {
    /// Sets `email`'s password, which signs the user out of every
    /// sign-in made with the old one (an administrator's tokens stay).
    pub fn set_password(&self, email: &str, password: &str) -> Result<()> {
        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(DriveError::bad(format!(
                "a password needs at least {MIN_PASSWORD_CHARS} characters"
            )));
        }
        let mut salt = [0u8; SALT_BYTES];
        getrandom::fill(&mut salt).map_err(|error| DriveError::new(500, "internalError", error.to_string()))?;
        let mut hash = [0u8; HASH_BYTES];
        pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iterations(ITERATIONS)?, &salt, password.as_bytes(), &mut hash);
        self.with_tx(|tx| {
            let user: i64 = tx
                .query_row("SELECT id FROM users WHERE email = ?1", [email], |row| row.get(0))
                .optional()?
                .ok_or_else(|| DriveError::new(404, "notFound", format!("no user {email}")))?;
            tx.execute(
                "INSERT INTO passwords (user, salt, hash, iterations) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(user) DO UPDATE SET salt = excluded.salt, hash = excluded.hash,
                 iterations = excluded.iterations",
                params![user, salt.as_slice(), hash.as_slice(), ITERATIONS],
            )?;
            tx.execute("DELETE FROM tokens WHERE user = ?1 AND grant_hash IS NOT NULL", [user])?;
            tx.execute(
                "DELETE FROM refresh_tokens WHERE grant_hash IN (SELECT hash FROM grants WHERE user = ?1)",
                [user],
            )?;
            tx.execute("DELETE FROM grants WHERE user = ?1", [user])?;
            tx.execute("DELETE FROM codes WHERE user = ?1", [user])?;
            Ok(())
        })
    }

    /// The user these are the email and password of. Slow by design: call
    /// it off an async runtime's threads.
    pub fn check_password(&self, email: &str, password: &str) -> Result<Option<User>> {
        let stored = self.with_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT users.id, users.email, users.root, passwords.salt, passwords.hash, passwords.iterations
                     FROM users JOIN passwords ON passwords.user = users.id WHERE users.email = ?1",
                    [email],
                    |row| {
                        let user = User {
                            id: row.get(0)?,
                            email: row.get(1)?,
                            root: row.get(2)?,
                        };
                        Ok((user, row.get::<_, Vec<u8>>(3)?, row.get::<_, Vec<u8>>(4)?, row.get::<_, u32>(5)?))
                    },
                )
                .optional()?)
        })?;
        let Some((user, salt, hash, count)) = stored else {
            // As slow as a real check, so the time taken does not tell
            // whether the address has an account.
            let mut wasted = [0u8; HASH_BYTES];
            pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iterations(ITERATIONS)?, &[0; SALT_BYTES], password.as_bytes(), &mut wasted);
            return Ok(None);
        };
        // `verify` answers a mismatch with its error, the only outcome it
        // reports besides a match.
        let matched = pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, iterations(count)?, &salt, password.as_bytes(), &hash).is_ok();
        Ok(matched.then_some(user))
    }

    /// A code for `user` and this request, to redeem at `/token`.
    pub fn issue_code(&self, user: &User, request: &AuthRequest) -> Result<String> {
        let code = random_text::<32>()?;
        let now = now_ms();
        self.with_tx(|tx| {
            tx.execute(
                "INSERT INTO codes (hash, user, client_id, redirect_uri, challenge, scope, expires_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    token_hash(&code),
                    user.id,
                    request.client_id,
                    request.redirect_uri,
                    request.challenge,
                    DRIVE_SCOPE,
                    now + CODE_LIFETIME_MS
                ],
            )?;
            tx.execute("DELETE FROM codes WHERE expires_ms <= ?1", [now])?;
            Ok(())
        })?;
        Ok(code)
    }

    /// RFC 6749 section 4.1.3, with RFC 7636 section 4.6's check.
    pub fn redeem_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> std::result::Result<Issued, OAuthError> {
        let hash = token_hash(code);
        self.with_tx(|tx| {
            type Row = (i64, String, String, String, String, i64, Option<String>);
            let row: Option<Row> = tx
                .query_row(
                    "SELECT user, client_id, redirect_uri, challenge, scope, expires_ms, grant_hash
                     FROM codes WHERE hash = ?1",
                    [&hash],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?)),
                )
                .optional()?;
            let Some((user, client, redirect, challenge, scope, expires_ms, used)) = row else {
                return Ok(Err(OAuthError::grant("the code is unknown or expired")));
            };
            if let Some(grant) = used {
                revoke_grant(tx, &grant)?;
                return Ok(Err(OAuthError::grant("the code was used before, so what it gave is revoked")));
            }
            if expires_ms <= now_ms() {
                return Ok(Err(OAuthError::grant("the code expired")));
            }
            if client != client_id {
                return Ok(Err(OAuthError::grant("the code was given to another client")));
            }
            if redirect != redirect_uri {
                return Ok(Err(OAuthError::grant("redirect_uri is not the authorization request's")));
            }
            if !pkce_matches(verifier, &challenge) {
                return Ok(Err(OAuthError::grant("code_verifier does not match the code_challenge")));
            }
            // The grant is named by its first refresh token's hash, which
            // keeps naming it as the tokens rotate.
            let now = now_ms();
            let grant = token_hash(&random_text::<32>()?);
            tx.execute(
                "INSERT INTO grants (hash, user, client_id, scope, created_ms, used_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![grant, user, client, scope, now],
            )?;
            let refresh = issue_refresh(tx, &grant, now)?;
            tx.execute("UPDATE codes SET grant_hash = ?1 WHERE hash = ?2", params![grant, hash])?;
            // Google's limit of grants per user and client: the oldest go.
            let surplus: Vec<String> = tx
                .prepare(
                    "SELECT hash FROM grants WHERE user = ?1 AND client_id = ?2
                     ORDER BY rowid DESC LIMIT -1 OFFSET ?3",
                )?
                .query_map(params![user, client, GRANTS_PER_CLIENT], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            for old in &surplus {
                revoke_grant(tx, old)?;
            }
            let access = issue_access(tx, user, &grant)?;
            Ok(Ok(Issued {
                access_token: access,
                refresh_token: Some(refresh),
                scope,
            }))
        })?
    }

    /// RFC 6749 section 6, with RFC 9700 section 4.14.2's rotation: each
    /// refresh gives a new refresh token and spends the one presented. A
    /// spent one presented again means two parties hold the grant (one of
    /// them having stolen it), so the grant ends: "it will revoke the active
    /// refresh token". A grant unused for six months ends too.
    pub fn refresh_grant(&self, refresh_token: &str, client_id: &str) -> std::result::Result<Issued, OAuthError> {
        let presented = token_hash(refresh_token);
        self.with_tx(|tx| {
            type Row = (String, bool, i64, String, String, i64);
            let row: Option<Row> = tx
                .query_row(
                    "SELECT grants.hash, refresh_tokens.active, grants.user, grants.client_id, grants.scope,
                            COALESCE(grants.used_ms, grants.created_ms)
                     FROM refresh_tokens JOIN grants ON grants.hash = refresh_tokens.grant_hash
                     WHERE refresh_tokens.hash = ?1",
                    [&presented],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
                )
                .optional()?;
            let Some((grant, active, user, client, scope, used_ms)) = row else {
                return Ok(Err(OAuthError::grant("the refresh token is unknown or revoked")));
            };
            if !active {
                revoke_grant(tx, &grant)?;
                return Ok(Err(OAuthError::grant(
                    "the refresh token was replaced before and is used again, so the sign-in is revoked",
                )));
            }
            if client != client_id {
                return Ok(Err(OAuthError::grant("the refresh token was given to another client")));
            }
            let now = now_ms();
            if now - used_ms > UNUSED_LIMIT_MS {
                revoke_grant(tx, &grant)?;
                return Ok(Err(OAuthError::grant("the sign-in was not used for six months")));
            }
            tx.execute("UPDATE refresh_tokens SET active = 0 WHERE hash = ?1", [&presented])?;
            let refresh = issue_refresh(tx, &grant, now)?;
            tx.execute("UPDATE grants SET used_ms = ?1 WHERE hash = ?2", params![now, grant])?;
            // Spent tokens are kept to recognise a replay ("information about
            // the relationship is retained"), for as long as an unused grant
            // lives.
            tx.execute(
                "DELETE FROM refresh_tokens WHERE grant_hash = ?1 AND active = 0 AND created_ms < ?2",
                params![grant, now - UNUSED_LIMIT_MS],
            )?;
            Ok(Ok(Issued {
                access_token: issue_access(tx, user, &grant)?,
                refresh_token: Some(refresh),
                scope,
            }))
        })?
    }

    /// RFC 7009: a refresh token, spent or not, ends its grant and every
    /// access token the grant gave ("SHOULD also invalidate all access
    /// tokens based on the same authorization grant"); an access token goes
    /// alone. An unknown token changes nothing.
    pub fn revoke(&self, token: &str) -> Result<()> {
        let hash = token_hash(token);
        self.with_tx(|tx| {
            let grant: Option<String> = tx
                .query_row("SELECT grant_hash FROM refresh_tokens WHERE hash = ?1", [&hash], |row| row.get(0))
                .optional()?;
            match grant {
                Some(grant) => revoke_grant(tx, &grant)?,
                None => {
                    tx.execute("DELETE FROM tokens WHERE hash = ?1", [&hash])?;
                }
            }
            Ok(())
        })
    }
}

fn iterations(count: u32) -> Result<NonZeroU32> {
    NonZeroU32::new(count).ok_or_else(|| DriveError::new(500, "internalError", "a stored password has no iteration count"))
}

/// An authorization request (RFC 6749 section 4.1.1 with RFC 7636's
/// `code_challenge`), checked before the sign-in page shows and again when
/// it is posted.
#[derive(Clone, Debug)]
pub struct AuthRequest {
    pub client_id: String,
    /// As the client sent it: the code is bound to this exact text (RFC
    /// 6749 section 4.1.3).
    pub redirect_uri: String,
    redirect: Url,
    pub challenge: String,
    pub state: Option<String>,
    pub login_hint: Option<String>,
}

/// Why an authorization request is refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No usable client or redirect: told on the page, never redirected to
    /// (RFC 6749 section 4.1.2.1).
    Page(String),
    /// Sent back to the client's loopback redirect as an RFC 6749 section
    /// 4.1.2.1 `error` with a description.
    Redirect(String, &'static str, String),
}

/// RFC 8252 section 7.3's loopback redirect (and section 8.3's
/// `localhost`, which it does not recommend but which works alike).
fn loopback(redirect: &str) -> Option<Url> {
    let url = Url::parse(redirect).ok()?;
    let host = url.host()?;
    let loopback = match host {
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
        url::Host::Domain(name) => name == "localhost",
    };
    (url.scheme() == "http" && loopback && url.fragment().is_none()).then_some(url)
}

impl AuthRequest {
    pub fn read(params: &HashMap<String, String>) -> std::result::Result<Self, Refusal> {
        let get = |name: &str| params.get(name).map(String::as_str).filter(|value| !value.is_empty());
        let client_id = get("client_id").ok_or_else(|| Refusal::Page("The request names no client (client_id).".into()))?;
        let redirect = get("redirect_uri").ok_or_else(|| Refusal::Page("The request has no redirect_uri.".into()))?;
        let Some(url) = loopback(redirect) else {
            return Err(Refusal::Page(format!(
                "The redirect {redirect:?} does not go back to this computer: this server sends codes only to \
                 loopback addresses (http://127.0.0.1:PORT/, http://[::1]:PORT/ or http://localhost:PORT/)."
            )));
        };
        let state = get("state");
        let refuse = |error: &'static str, description: &str| {
            Err(Refusal::Redirect(
                redirect_with(&url, &[("error", error), ("error_description", description)], state),
                error,
                description.to_owned(),
            ))
        };
        if get("response_type") != Some("code") {
            return refuse("unsupported_response_type", "only response_type=code is served");
        }
        if get("code_challenge_method") != Some("S256") {
            return refuse("invalid_request", "PKCE with code_challenge_method=S256 is required");
        }
        let challenge = match get("code_challenge") {
            Some(challenge)
                if challenge.len() == 43 && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                challenge
            }
            _ => return refuse("invalid_request", "code_challenge must be an S256 challenge"),
        };
        if !get("scope").is_some_and(|scope| scope.split(' ').any(|wanted| wanted == DRIVE_SCOPE)) {
            return refuse("invalid_scope", "this server serves the scope https://www.googleapis.com/auth/drive");
        }
        Ok(Self {
            client_id: client_id.to_owned(),
            redirect_uri: redirect.to_owned(),
            redirect: url.clone(),
            challenge: challenge.to_owned(),
            state: state.map(str::to_owned),
            login_hint: get("login_hint").map(str::to_owned),
        })
    }

    /// Where the browser goes with `code`.
    pub fn redirect_with_code(&self, code: &str) -> String {
        redirect_with(&self.redirect, &[("code", code)], self.state.as_deref())
    }
}

/// The client's redirect with `pairs` and `state` added to its query.
fn redirect_with(redirect: &Url, pairs: &[(&str, &str)], state: Option<&str>) -> String {
    let mut url = redirect.clone();
    {
        let mut query = url.query_pairs_mut();
        for (key, value) in pairs {
            query.append_pair(key, value);
        }
        if let Some(state) = state {
            query.append_pair("state", state);
        }
    }
    url.to_string()
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The sign-in page: the request's fields carried in hidden inputs, posted
/// back to the same address.
pub fn sign_in_page(server: &str, request: &AuthRequest, email: &str, problem: Option<&str>) -> String {
    let hidden = [
        ("client_id", Some(request.client_id.as_str())),
        ("redirect_uri", Some(request.redirect_uri.as_str())),
        ("response_type", Some("code")),
        ("scope", Some(DRIVE_SCOPE)),
        ("code_challenge", Some(request.challenge.as_str())),
        ("code_challenge_method", Some("S256")),
        ("state", request.state.as_deref()),
    ]
    .iter()
    .filter_map(|(name, value)| value.map(|value| format!(r#"<input type="hidden" name="{name}" value="{}">"#, escape(value))))
    .collect::<String>();
    let problem = problem.map_or_else(String::new, |problem| format!(r#"<p class="problem" role="alert">{}</p>"#, escape(problem)));
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in to drivesync-server</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; margin: 0; display: grid; min-height: 100vh; place-items: center; background: #f4f5f7; color: #1d2330; }}
main {{ width: min(26rem, 92vw); background: #fff; padding: 2rem; border-radius: 12px; box-shadow: 0 1px 3px #0002; }}
h1 {{ font-size: 1.3rem; margin: 0 0 .25rem; }} p {{ margin: .25rem 0 1rem; color: #4a5263; }}
label {{ display: block; margin-top: 1rem; font-weight: 600; }}
input[type=email], input[type=password] {{ width: 100%; box-sizing: border-box; font: inherit; padding: .55rem .7rem; margin-top: .3rem; border: 1px solid #b9bfcc; border-radius: 8px; }}
button {{ margin-top: 1.5rem; width: 100%; font: inherit; font-weight: 600; padding: .65rem; border: 0; border-radius: 8px; background: #2759c7; color: #fff; cursor: pointer; }}
button:focus-visible, input:focus-visible {{ outline: 3px solid #2759c780; outline-offset: 2px; }}
.problem {{ color: #a3121f; font-weight: 600; }}
@media (prefers-color-scheme: dark) {{ body {{ background: #15181e; color: #e7e9ee; }} main {{ background: #1f232b; }} p {{ color: #aab1c0; }} input[type=email], input[type=password] {{ background: #15181e; color: inherit; border-color: #434a58; }} .problem {{ color: #ff8a93; }} }}
</style></head>
<body><main>
<h1>Sign in to drivesync-server</h1>
<p>{server}: {client} asks for your whole Drive on this server.</p>
{problem}
<form method="post" autocomplete="on">{hidden}
<label for="email">Email</label><input id="email" name="email" type="email" required autocomplete="username" value="{email}">
<label for="password">Password</label><input id="password" name="password" type="password" required autocomplete="current-password">
<button type="submit">Sign in</button>
</form></main></body></html>
"#,
        server = escape(server),
        client = escape(&request.client_id),
        email = escape(email),
    )
}

/// The page for a request that cannot go back to its client.
pub fn refusal_page(reason: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in refused</title></head>\
         <body><main><h1>This sign-in cannot go ahead</h1><p>{}</p></main></body></html>",
        escape(reason)
    )
}

/// RFC 8414 section 2, for `issuer`.
pub fn metadata(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/o/oauth2/v2/auth"),
        "token_endpoint": format!("{issuer}/token"),
        "revocation_endpoint": format!("{issuer}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [DRIVE_SCOPE],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 Appendix B, as drive-api's test has it.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const REDIRECT: &str = "http://127.0.0.1:41234/";

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect()
    }

    fn good() -> Vec<(&'static str, &'static str)> {
        vec![
            ("client_id", "drivesync"),
            ("redirect_uri", REDIRECT),
            ("response_type", "code"),
            ("scope", DRIVE_SCOPE),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("state", "s1"),
        ]
    }

    fn with(change: (&'static str, &'static str)) -> HashMap<String, String> {
        let mut pairs = good();
        pairs.retain(|(key, _)| *key != change.0);
        pairs.push(change);
        params(&pairs)
    }

    #[test]
    fn the_pkce_check_takes_rfc7636s_example() {
        assert!(pkce_matches(VERIFIER, CHALLENGE));
        assert!(!pkce_matches(&VERIFIER.replace('d', "e"), CHALLENGE));
        assert!(!pkce_matches("short", CHALLENGE), "under 43 characters");
    }

    #[test]
    fn requests_that_cannot_come_back_here_are_refused_on_the_page() {
        assert!(AuthRequest::read(&params(&good())).is_ok());
        for redirect in ["https://attacker.example/cb", "http://192.168.1.5:8080/", "http://127.0.0.1.attacker.example/", "urn:ietf:wg:oauth:2.0:oob"] {
            assert!(matches!(AuthRequest::read(&with(("redirect_uri", redirect))), Err(Refusal::Page(_))), "{redirect}");
        }
        for redirect in ["http://[::1]:5000/cb", "http://localhost:5000/"] {
            assert!(AuthRequest::read(&with(("redirect_uri", redirect))).is_ok(), "{redirect}");
        }
        assert!(matches!(AuthRequest::read(&with(("client_id", ""))), Err(Refusal::Page(_))));
    }

    #[test]
    fn other_faults_go_back_to_the_client() {
        let error = |change| match AuthRequest::read(&with(change)) {
            Err(Refusal::Redirect(location, error, _)) => (location, error),
            other => panic!("{other:?}"),
        };
        assert_eq!(error(("response_type", "token")).1, "unsupported_response_type");
        assert_eq!(error(("code_challenge_method", "plain")).1, "invalid_request");
        assert_eq!(error(("code_challenge", "too-short")).1, "invalid_request");
        let (location, scope) = error(("scope", "email"));
        assert_eq!(scope, "invalid_scope");
        assert!(location.starts_with("http://127.0.0.1:41234/?error=invalid_scope&error_description="), "{location}");
        assert!(location.ends_with("&state=s1"), "{location}");
        let request = AuthRequest::read(&params(&good())).unwrap();
        assert_eq!(request.redirect_with_code("c1"), "http://127.0.0.1:41234/?code=c1&state=s1");
    }

    /// Ann with a password, and the administrator's token made with her.
    fn signed_up() -> (tempfile::TempDir, Drive, User, String) {
        let dir = tempfile::tempdir().unwrap();
        let drive = Drive::open(dir.path(), "http://127.0.0.1:1").unwrap();
        let admin = drive.add_user("ann@example.org").unwrap();
        let user = drive.user_for_token(&admin).unwrap().unwrap();
        drive.set_password("ann@example.org", "correct horse").unwrap();
        (dir, drive, user, admin)
    }

    fn signed_in(drive: &Drive, user: &User) -> Issued {
        let request = AuthRequest::read(&params(&good())).unwrap();
        let code = drive.issue_code(user, &request).unwrap();
        drive.redeem_code(&code, "drivesync", REDIRECT, VERIFIER).unwrap()
    }

    #[test]
    fn a_sign_in_goes_from_password_to_code_to_tokens_once() {
        let (_dir, drive, user, _) = signed_up();
        let id = |found: Option<User>| found.map(|user| user.id);
        assert_eq!(id(drive.check_password("ann@example.org", "correct horse").unwrap()), Some(user.id));
        assert_eq!(id(drive.check_password("ANN@example.org", "correct horse").unwrap()), Some(user.id));
        assert!(drive.check_password("ann@example.org", "wrong horse").unwrap().is_none());
        assert!(drive.check_password("nobody@example.org", "correct horse").unwrap().is_none());
        assert_eq!(drive.set_password("ann@example.org", "short").unwrap_err().status, 400);

        let request = AuthRequest::read(&params(&good())).unwrap();
        let code = drive.issue_code(&user, &request).unwrap();
        let refused = |client: &str, redirect: &str, verifier: &str| drive.redeem_code(&code, client, redirect, verifier).unwrap_err().error;
        assert_eq!(refused("another", REDIRECT, VERIFIER), "invalid_grant");
        assert_eq!(refused("drivesync", "http://127.0.0.1:9/", VERIFIER), "invalid_grant");
        assert_eq!(refused("drivesync", REDIRECT, &VERIFIER.replace('d', "e")), "invalid_grant");
        let issued = drive.redeem_code(&code, "drivesync", REDIRECT, VERIFIER).unwrap();
        assert_eq!(issued.scope, DRIVE_SCOPE);
        assert_eq!(id(drive.user_for_token(&issued.access_token).unwrap()), Some(user.id));
        // A second use is refused and takes back what the first gave.
        assert_eq!(refused("drivesync", REDIRECT, VERIFIER), "invalid_grant");
        assert!(drive.user_for_token(&issued.access_token).unwrap().is_none());
        assert!(drive.refresh_grant(issued.refresh_token.as_deref().unwrap(), "drivesync").is_err());
    }

    #[test]
    fn a_refresh_token_renews_until_revoked_or_the_password_changes() {
        let (_dir, drive, user, admin) = signed_up();
        let refresh = signed_in(&drive, &user).refresh_token.unwrap();
        assert_eq!(drive.refresh_grant(&refresh, "another").unwrap_err().error, "invalid_grant");
        let renewed = drive.refresh_grant(&refresh, "drivesync").unwrap();
        // RFC 9700 section 4.14.2: a new refresh token with every refresh.
        let refresh = renewed.refresh_token.clone().expect("a new refresh token");
        assert!(drive.user_for_token(&renewed.access_token).unwrap().is_some());
        // An hour on, the access token is refused (made to look old here).
        drive
            .with_tx(|tx| {
                tx.execute("UPDATE tokens SET expires_ms = 1 WHERE grant_hash IS NOT NULL", [])?;
                Ok(())
            })
            .unwrap();
        assert!(drive.user_for_token(&renewed.access_token).unwrap().is_none());
        let again = drive.refresh_grant(&refresh, "drivesync").unwrap();
        let refresh = again.refresh_token.clone().expect("a new refresh token");
        drive.set_password("ann@example.org", "another horse").unwrap();
        assert!(drive.user_for_token(&again.access_token).unwrap().is_none(), "signed out by the new password");
        assert!(drive.refresh_grant(&refresh, "drivesync").is_err());
        assert!(drive.user_for_token(&admin).unwrap().is_some(), "the administrator's token stays");
        let fresh = signed_in(&drive, &user);
        drive.revoke(fresh.refresh_token.as_deref().unwrap()).unwrap();
        assert!(drive.user_for_token(&fresh.access_token).unwrap().is_none(), "RFC 7009: the grant's tokens go");
        drive.revoke("not a token").unwrap();
    }

    #[test]
    fn a_spent_refresh_token_used_again_ends_its_sign_in() {
        // RFC 9700 section 4.14.2: one of two parties holding a grant
        // "will present an invalidated refresh token", and the server "will
        // revoke the active refresh token".
        let (_dir, drive, user, _) = signed_up();
        let first = signed_in(&drive, &user).refresh_token.unwrap();
        let renewed = drive.refresh_grant(&first, "drivesync").unwrap();
        let second = renewed.refresh_token.clone().unwrap();
        assert_ne!(first, second);
        assert_eq!(drive.refresh_grant(&first, "drivesync").unwrap_err().error, "invalid_grant");
        assert_eq!(drive.refresh_grant(&second, "drivesync").unwrap_err().error, "invalid_grant", "the active one went too");
        assert!(drive.user_for_token(&renewed.access_token).unwrap().is_none(), "and the grant's access tokens");
        // Revoking with a spent token ends the grant as well (RFC 7009).
        let other = signed_in(&drive, &user);
        let spent = other.refresh_token.unwrap();
        let next = drive.refresh_grant(&spent, "drivesync").unwrap();
        drive.revoke(&spent).unwrap();
        assert!(drive.refresh_grant(next.refresh_token.as_deref().unwrap(), "drivesync").is_err());
    }

    #[test]
    fn a_sign_in_unused_for_six_months_ends_and_a_client_keeps_its_newest_hundred() {
        let (_dir, drive, user, _) = signed_up();
        let old = signed_in(&drive, &user).refresh_token.unwrap();
        drive
            .with_tx(|tx| {
                tx.execute("UPDATE grants SET used_ms = ?1", [now_ms() - UNUSED_LIMIT_MS - 1])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(drive.refresh_grant(&old, "drivesync").unwrap_err().error, "invalid_grant");

        let first = signed_in(&drive, &user).refresh_token.unwrap();
        let mut last = String::new();
        for _ in 0..GRANTS_PER_CLIENT {
            last = signed_in(&drive, &user).refresh_token.unwrap();
        }
        assert!(drive.refresh_grant(&first, "drivesync").is_err(), "the 101st sign-in ended the oldest");
        assert!(drive.refresh_grant(&last, "drivesync").is_ok());
    }

    #[test]
    fn a_grant_from_before_rotation_keeps_working_and_then_rotates() {
        let (dir, drive, user, _) = signed_up();
        let refresh = signed_in(&drive, &user).refresh_token.unwrap();
        // The old layout: the grant named by its one refresh token's hash,
        // and no table of refresh tokens.
        drive
            .with_tx(|tx| {
                let grant: String = tx.query_row("SELECT hash FROM grants", [], |row| row.get(0))?;
                tx.execute("UPDATE grants SET hash = ?1 WHERE hash = ?2", params![token_hash(&refresh), grant])?;
                tx.execute("UPDATE tokens SET grant_hash = ?1 WHERE grant_hash = ?2", params![token_hash(&refresh), grant])?;
                tx.execute("DROP TABLE refresh_tokens", [])?;
                Ok(())
            })
            .unwrap();
        drop(drive);
        let drive = Drive::open(dir.path(), "http://127.0.0.1:1").unwrap();
        let renewed = drive.refresh_grant(&refresh, "drivesync").unwrap();
        let next = renewed.refresh_token.clone().unwrap();
        assert!(drive.refresh_grant(&next, "drivesync").is_ok());
    }

    #[test]
    fn the_page_escapes_what_it_is_given() {
        let mut request = AuthRequest::read(&params(&good())).unwrap();
        request.client_id = "<script>".into();
        let page = sign_in_page("https://h", &request, "a\"b@example.org", Some("x & y"));
        assert!(page.contains("&lt;script&gt;") && !page.contains("<script>"));
        assert!(page.contains("a&quot;b@example.org") && page.contains("x &amp; y"));
    }
}
