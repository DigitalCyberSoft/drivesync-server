//! Drive API v3's HTTP shapes over `Drive`: the requests drivesync sends
//! (`crates/drive-api/src/client.rs`), uploads of the three upload types,
//! and Drive's error bodies. Anything else is answered "not implemented".

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::auth::{self, AuthRequest, OAuthError, Refusal};
use crate::drive::{Drive, DriveError, Result, Session, Upload, User};

/// Room for a multipart upload (5,000,000 bytes and its metadata) and for a
/// resumable chunk (drivesync sends 8 MiB).
const MAX_BODY: usize = 64 << 20;
/// Room for a sign-in form or a token request, which come without a token.
const MAX_FORM: usize = 64 << 10;
/// Sign-in's paths, served without a bearer token (`auth`).
const SIGN_IN: [&str; 4] = ["/o/oauth2/v2/auth", "/token", "/revoke", "/.well-known/oauth-authorization-server"];
const OCTET_STREAM: &str = "application/octet-stream";

type Reply = Response<BoxBody<Bytes, std::io::Error>>;

/// A file's content as a response body, read from disk 64 KiB at a time,
/// so a download of any size holds that much in memory; its exact length
/// becomes the Content-Length.
struct FileBody {
    file: tokio::fs::File,
    left: u64,
    buffer: Box<[u8]>,
}

impl hyper::body::Body for FileBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::io::Result<Frame<Bytes>>>> {
        use std::task::Poll;
        let this = &mut *self;
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let want = this.buffer.len().min(usize::try_from(this.left).unwrap_or(usize::MAX));
        let mut read = tokio::io::ReadBuf::new(&mut this.buffer[..want]);
        match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut this.file), context, &mut read) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Ready(Ok(())) if read.filled().is_empty() => Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the stored file ended before its length",
            )))),
            Poll::Ready(Ok(())) => {
                this.left -= read.filled().len() as u64;
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(read.filled())))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.left)
    }
}

/// A stored blob as a download (`alt=media`).
fn blob_reply(content_type: &str, (file, size): (std::fs::File, u64)) -> Reply {
    let body = FileBody {
        file: tokio::fs::File::from_std(file),
        left: size,
        buffer: vec![0; 64 << 10].into_boxed_slice(),
    };
    let mut reply = Response::new(body.boxed());
    let value = HeaderValue::from_str(content_type).unwrap_or(HeaderValue::from_static(OCTET_STREAM));
    reply.headers_mut().insert(header::CONTENT_TYPE, value);
    reply
}

/// Serves connections until the listener fails, over TLS when `tls` is
/// given.
pub async fn serve(listener: TcpListener, drive: Arc<Drive>, tls: Option<Arc<rustls::ServerConfig>>) -> std::io::Result<()> {
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    loop {
        let (stream, peer) = listener.accept().await?;
        let (drive, acceptor) = (drive.clone(), acceptor.clone());
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let drive = drive.clone();
                async move { Ok::<_, Infallible>(respond(&drive, request).await) }
            });
            // The connection's own task is the boundary: a client that
            // drops a connection, or fails the handshake, ends this task
            // and nothing else.
            let served = match acceptor {
                Some(acceptor) => match acceptor.accept(stream).await {
                    Ok(tls) => http1::Builder::new().serve_connection(TokioIo::new(tls), service).await,
                    Err(error) => {
                        eprintln!("drivesync-server: TLS handshake from {peer}: {error}");
                        return;
                    }
                },
                None => http1::Builder::new().serve_connection(TokioIo::new(stream), service).await,
            };
            if let Err(error) = served {
                eprintln!("drivesync-server: connection from {peer}: {error}");
            }
        });
    }
}

async fn respond(drive: &Arc<Drive>, request: Request<Incoming>) -> Reply {
    if SIGN_IN.contains(&request.uri().path()) {
        return sign_in(drive, request).await;
    }
    match route(drive, request).await {
        Ok(reply) => reply,
        Err(error) => json_reply(error.status, &error.to_json()),
    }
}

fn no_store(mut reply: Reply) -> Reply {
    reply.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    reply
}

fn html(status: u16, page: String) -> Reply {
    let mut reply = no_store(reply(status, "text/html; charset=utf-8", Bytes::from(page)));
    let headers = reply.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
    );
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    reply
}

/// A 302 to `location`, a URL the url crate wrote, so a valid header.
fn redirect(location: &str) -> Reply {
    match HeaderValue::from_str(location) {
        Ok(value) => {
            let mut reply = no_store(reply(302, "text/plain; charset=utf-8", Bytes::new()));
            reply.headers_mut().insert(header::LOCATION, value);
            reply
        }
        Err(_) => html(500, auth::refusal_page("The redirect address could not be written.")),
    }
}

fn oauth_error(error: &OAuthError) -> Reply {
    no_store(json_reply(error.status, &error.to_json()))
}

fn refused(refusal: Refusal) -> Reply {
    match refusal {
        Refusal::Page(reason) => html(400, auth::refusal_page(&reason)),
        Refusal::Redirect(location, _, _) => redirect(&location),
    }
}

/// Sign-in (`auth`): the metadata, the sign-in page and its form, the token
/// endpoint and revocation.
async fn sign_in(drive: &Arc<Drive>, request: Request<Incoming>) -> Reply {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let mut params: HashMap<String, String> = request
        .uri()
        .query()
        .map(|query| url::form_urlencoded::parse(query.as_bytes()).into_owned().collect())
        .unwrap_or_default();
    let basic = basic_client(request.headers());
    let body = match Limited::new(request.into_body(), MAX_FORM).collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return oauth_error(&OAuthError::request("the request body is larger than a form")),
    };
    // A form posted without an action carries the page's query too; its
    // own fields win.
    if method == Method::POST {
        params.extend(url::form_urlencoded::parse(&body).into_owned());
    }
    // RFC 6749 section 2.3.1: a client may authenticate with HTTP Basic,
    // its ID then in the header instead of the form (section 4.1.3). This
    // server issues no client passwords, so the password is not checked.
    if let Some(client) = basic
        && !params.contains_key("client_id")
    {
        params.insert("client_id".to_owned(), client);
    }
    match (&method, path.as_str()) {
        (&Method::GET, "/.well-known/oauth-authorization-server") => json_reply(200, &auth::metadata(drive.public())),
        (&Method::GET, "/o/oauth2/v2/auth") => match AuthRequest::read(&params) {
            Ok(request) => {
                let hint = request.login_hint.clone().unwrap_or_default();
                html(200, auth::sign_in_page(drive.public(), &request, &hint, None))
            }
            Err(refusal) => refused(refusal),
        },
        (&Method::POST, "/o/oauth2/v2/auth") => {
            let request = match AuthRequest::read(&params) {
                Ok(request) => request,
                Err(refusal) => return refused(refusal),
            };
            let email = params.get("email").cloned().unwrap_or_default();
            let password = params.get("password").cloned().unwrap_or_default();
            // PBKDF2 is slow by design, so it runs off the async threads.
            let checked = {
                let (drive, email) = (drive.clone(), email.clone());
                tokio::task::spawn_blocking(move || drive.check_password(&email, &password)).await
            };
            match checked {
                Ok(Ok(Some(user))) => match drive.issue_code(&user, &request) {
                    Ok(code) => redirect(&request.redirect_with_code(&code)),
                    Err(error) => html(500, auth::refusal_page(&error.message)),
                },
                Ok(Ok(None)) => html(
                    200,
                    auth::sign_in_page(drive.public(), &request, &email, Some("That email and password do not match an account here.")),
                ),
                Ok(Err(error)) => html(500, auth::refusal_page(&error.message)),
                Err(_) => html(500, auth::refusal_page("Checking the password stopped unexpectedly.")),
            }
        }
        (&Method::POST, "/token") => match token(drive, &params) {
            Ok(issued) => no_store(json_reply(200, &issued.to_json())),
            Err(error) => oauth_error(&error),
        },
        (&Method::POST, "/revoke") => match params.get("token") {
            Some(token) => match drive.revoke(token) {
                Ok(()) => no_store(reply(200, "text/plain; charset=utf-8", Bytes::new())),
                Err(error) => oauth_error(&error.into()),
            },
            None => oauth_error(&OAuthError::request("token is required")),
        },
        _ => oauth_error(&OAuthError::request(format!("{method} {path} is not served"))),
    }
}

/// The client ID of an `Authorization: Basic` header: RFC 6749 section
/// 2.3.1 has the ID and password form-encoded, joined by a colon, in base64.
fn basic_client(headers: &HeaderMap) -> Option<String> {
    use base64::Engine;
    let encoded = header_text(headers, "authorization")?.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let id = text.split(':').next()?;
    let id: String = url::form_urlencoded::parse(format!("id={id}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())?;
    (!id.is_empty()).then_some(id)
}

/// RFC 6749 sections 4.1.3 and 6.
fn token(drive: &Drive, params: &HashMap<String, String>) -> std::result::Result<auth::Issued, OAuthError> {
    let get = |name: &str| params.get(name).map(String::as_str).filter(|value| !value.is_empty());
    match get("grant_type") {
        Some("authorization_code") => match (get("code"), get("client_id"), get("redirect_uri"), get("code_verifier")) {
            (Some(code), Some(client), Some(redirect), Some(verifier)) => drive.redeem_code(code, client, redirect, verifier),
            _ => Err(OAuthError::request("code, client_id, redirect_uri and code_verifier are required")),
        },
        Some("refresh_token") => match (get("refresh_token"), get("client_id")) {
            (Some(refresh), Some(client)) => drive.refresh_grant(refresh, client),
            _ => Err(OAuthError::request("refresh_token and client_id are required")),
        },
        Some(other) => Err(OAuthError::unsupported_grant(other)),
        None => Err(OAuthError::request("grant_type is required")),
    }
}

fn reply(status: u16, content_type: &str, body: Bytes) -> Reply {
    let mut reply = Response::new(Full::new(body).map_err(|never: Infallible| match never {}).boxed());
    *reply.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let value = HeaderValue::from_str(content_type).unwrap_or(HeaderValue::from_static(OCTET_STREAM));
    reply.headers_mut().insert(header::CONTENT_TYPE, value);
    reply
}

fn json_reply(status: u16, value: &Value) -> Reply {
    reply(status, "application/json; charset=UTF-8", Bytes::from(value.to_string()))
}

fn bad(message: impl Into<String>) -> DriveError {
    DriveError::new(400, "badRequest", message)
}

fn json_body(body: &[u8]) -> Result<Value> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body).map_err(|error| bad(format!("Invalid JSON payload: {error}")))
}

fn authenticate(drive: &Drive, headers: &HeaderMap) -> Result<User> {
    let unauthorized = || DriveError::new(401, "authError", "Request had invalid authentication credentials.");
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(unauthorized)?;
    drive.user_for_token(token)?.ok_or_else(unauthorized)
}

fn page_size(query: &HashMap<String, String>, default: usize) -> Result<usize> {
    match query.get("pageSize") {
        None => Ok(default),
        Some(text) => match text.parse::<usize>() {
            Ok(size) if (1..=1000).contains(&size) => Ok(size),
            _ => Err(bad(format!("Invalid value for pageSize: {text}"))),
        },
    }
}

fn no_shared_drive(query: &HashMap<String, String>) -> Result<()> {
    match query.get("driveId") {
        // Shared drives come with sharing (DESIGN.md section 4.8).
        Some(drive) => Err(DriveError::new(404, "notFound", format!("Shared drive not found: {drive}"))),
        None => Ok(()),
    }
}

async fn route(drive: &Drive, request: Request<Incoming>) -> Result<Reply> {
    let user = authenticate(drive, request.headers())?;
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let query: HashMap<String, String> = request
        .uri()
        .query()
        .map(|query| url::form_urlencoded::parse(query.as_bytes()).into_owned().collect())
        .unwrap_or_default();
    let headers = request.headers().clone();
    let body = Limited::new(request.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|error| DriveError::new(413, "uploadTooLarge", format!("reading the request: {error}")))?
        .to_bytes();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let media = query.get("alt").map(String::as_str) == Some("media");
    match (&method, segments.as_slice()) {
        (&Method::GET, ["drive", "v3", "about"]) => Ok(json_reply(
            200,
            &json!({
                "kind": "drive#about",
                "user": {
                    "kind": "drive#user",
                    "emailAddress": user.email,
                    "permissionId": drive.permission_id(&user)?,
                    "me": true,
                },
            }),
        )),
        (&Method::GET, ["drive", "v3", "files"]) => list(drive, &user, &query),
        (&Method::POST, ["drive", "v3", "files"]) => {
            let item = drive.create(&user, &json_body(&body)?, None)?;
            Ok(json_reply(200, &drive.render(&user, &item)?))
        }
        (&Method::GET, ["drive", "v3", "files", id, "permissions"]) => Ok(json_reply(
            200,
            &json!({ "kind": "drive#permissionList", "permissions": drive.permissions(&user, id)? }),
        )),
        (&Method::POST, ["drive", "v3", "files", id, "permissions"]) => {
            if query.get("transferOwnership").is_some_and(|transfer| transfer == "true") {
                return Err(DriveError::new(501, "notImplemented", "Ownership transfer is not served here."));
            }
            Ok(json_reply(200, &drive.share(&user, id, &json_body(&body)?)?))
        }
        (&Method::GET, ["drive", "v3", "files", id, "permissions", permission]) => {
            Ok(json_reply(200, &drive.permission(&user, id, permission)?))
        }
        (&Method::PATCH, ["drive", "v3", "files", id, "permissions", permission]) => {
            // A new role for the same user: the address is the permission's.
            let found = drive.permission(&user, id, permission)?;
            let mut change = json_body(&body)?;
            change["type"] = json!("user");
            change["emailAddress"] = found["emailAddress"].clone();
            Ok(json_reply(200, &drive.share(&user, id, &change)?))
        }
        (&Method::DELETE, ["drive", "v3", "files", id, "permissions", permission]) => {
            drive.unshare(&user, id, permission)?;
            Ok(reply(204, "text/plain; charset=utf-8", Bytes::new()))
        }
        (&Method::GET, ["drive", "v3", "files", "generateIds"]) => {
            if query.get("space").is_some_and(|space| space != "drive") {
                return Err(bad("Only the drive space is served here."));
            }
            let count = match query.get("count") {
                None => 10,
                Some(text) => text.parse().map_err(|_| bad(format!("Invalid value for count: {text}")))?,
            };
            let kind = query.get("type").map_or("files", String::as_str);
            let ids = drive.generate_ids(&user, count, kind)?;
            Ok(json_reply(200, &json!({ "kind": "drive#generatedIds", "space": "drive", "ids": ids })))
        }
        (&Method::GET, ["drive", "v3", "files", id]) => {
            let item = drive.get(&user, id)?;
            if !media {
                return Ok(json_reply(200, &drive.render(&user, &item)?));
            }
            let head = item.head.ok_or_else(|| {
                DriveError::new(403, "fileNotDownloadable", "Only files with binary content can be downloaded.")
            })?;
            Ok(blob_reply(&head.mime, drive.open_blob(&head.blob)?))
        }
        (&Method::PATCH, ["drive", "v3", "files", id]) => {
            let item = drive.update(
                &user,
                id,
                &json_body(&body)?,
                query.get("addParents").map(String::as_str),
                query.get("removeParents").map(String::as_str),
                None,
            )?;
            Ok(json_reply(200, &drive.render(&user, &item)?))
        }
        (&Method::GET, ["drive", "v3", "files", id, "export"]) => {
            drive.get(&user, id)?;
            // No Google document lives here, and Drive exports only those.
            Err(DriveError::new(403, "fileNotExportable", "Export only supports Docs Editors files."))
        }
        (&Method::GET, ["drive", "v3", "files", id, "revisions"]) => {
            let revisions: Vec<Value> = drive.revisions(&user, id)?.iter().map(Drive::render_revision).collect();
            Ok(json_reply(200, &json!({ "kind": "drive#revisionList", "revisions": revisions })))
        }
        (&Method::GET, ["drive", "v3", "files", id, "revisions", revision]) => {
            let found = drive.get_revision(&user, id, revision)?;
            if media {
                Ok(blob_reply(&found.mime, drive.open_blob(&found.blob)?))
            } else {
                Ok(json_reply(200, &Drive::render_revision(&found)))
            }
        }
        (&Method::PATCH, ["drive", "v3", "files", id, "revisions", revision]) => {
            let keep = json_body(&body)?
                .get("keepForever")
                .and_then(Value::as_bool)
                .ok_or_else(|| bad("Only keepForever can be changed here."))?;
            let found = drive.keep_forever(&user, id, revision, keep)?;
            Ok(json_reply(200, &Drive::render_revision(&found)))
        }
        (&Method::GET, ["drive", "v3", "changes", "startPageToken"]) => {
            no_shared_drive(&query)?;
            Ok(json_reply(200, &json!({ "kind": "drive#startPageToken", "startPageToken": drive.start_token()? })))
        }
        (&Method::GET, ["drive", "v3", "changes"]) => changes(drive, &user, &query),
        (&Method::GET, ["drive", "v3", "drives"]) => Ok(json_reply(200, &json!({ "kind": "drive#driveList", "drives": [] }))),
        (&Method::POST, ["upload", "drive", "v3", "files"]) => upload(drive, &user, None, &query, &headers, &body),
        (&Method::PATCH, ["upload", "drive", "v3", "files", id]) => upload(drive, &user, Some(id), &query, &headers, &body),
        (&Method::PUT, ["upload", "drive", "v3", "files"] | ["upload", "drive", "v3", "files", _]) => {
            session_put(drive, &user, &query, &headers, &body)
        }
        _ => Err(DriveError::new(
            501,
            "notImplemented",
            format!("{method} {path} is not served here: this server answers the part of Drive API v3 that drivesync uses."),
        )),
    }
}

fn list(drive: &Drive, user: &User, query: &HashMap<String, String>) -> Result<Reply> {
    // An empty `q` filters nothing, as none.
    let filter = match query.get("q").map(|q| q.trim()).filter(|q| !q.is_empty()) {
        Some(q) => Some(crate::query::parse(q)?),
        None => None,
    };
    match query.get("corpora").map(String::as_str) {
        None | Some("user") => {}
        Some("drive") => no_shared_drive(query)?,
        Some(other) => return Err(bad(format!("Invalid value for corpora: {other}"))),
    }
    let (items, next) =
        drive.list(user, query.get("pageToken").map(String::as_str), page_size(query, 100)?, filter.as_ref())?;
    let files = drive.render_all(user, &items)?;
    let mut answer = json!({ "kind": "drive#fileList", "incompleteSearch": false, "files": files });
    if let Some(next) = next {
        answer["nextPageToken"] = Value::from(next);
    }
    Ok(json_reply(200, &answer))
}

fn changes(drive: &Drive, user: &User, query: &HashMap<String, String>) -> Result<Reply> {
    no_shared_drive(query)?;
    let token = query.get("pageToken").ok_or_else(|| bad("Required parameter: pageToken"))?;
    let page = drive.changes(user, token, page_size(query, 100)?)?;
    let changes = page
        .changes
        .iter()
        .map(|(id, item)| match item {
            Some(item) => Ok(json!({
                "kind": "drive#change",
                "changeType": "file",
                "removed": false,
                "fileId": id,
                "file": drive.render(user, item)?,
            })),
            None => Ok(json!({ "kind": "drive#change", "changeType": "file", "removed": true, "fileId": id })),
        })
        .collect::<Result<Vec<Value>>>()?;
    let mut answer = json!({ "kind": "drive#changeList", "changes": changes });
    if let Some(next) = page.next_page {
        answer["nextPageToken"] = Value::from(next);
    }
    if let Some(start) = page.new_start {
        answer["newStartPageToken"] = Value::from(start);
    }
    Ok(json_reply(200, &answer))
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn upload(
    drive: &Drive,
    user: &User,
    target: Option<&str>,
    query: &HashMap<String, String>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Reply> {
    let finish = |metadata: &Value, upload: Upload| -> Result<Reply> {
        let item = match target {
            None => drive.create(user, metadata, Some(upload))?,
            Some(id) => drive.update(user, id, metadata, None, None, Some(upload))?,
        };
        Ok(json_reply(200, &drive.render(user, &item)?))
    };
    match query.get("uploadType").map(String::as_str) {
        Some("multipart") => {
            let content_type = header_text(headers, "content-type").unwrap_or_default();
            let (metadata, mime, content) = multipart(content_type, body)?;
            let blob = drive.store_bytes(&content)?;
            finish(&metadata, Upload { blob, mime })
        }
        Some("media") => {
            let mime = header_text(headers, "content-type").unwrap_or(OCTET_STREAM).to_owned();
            let blob = drive.store_bytes(body)?;
            finish(&json!({}), Upload { blob, mime })
        }
        Some("resumable") => {
            let metadata = json_body(body)?;
            let mime = header_text(headers, "x-upload-content-type")
                .or_else(|| metadata.get("mimeType").and_then(Value::as_str))
                .unwrap_or(OCTET_STREAM)
                .to_owned();
            let size: u64 = header_text(headers, "x-upload-content-length")
                .ok_or_else(|| {
                    DriveError::new(501, "notImplemented", "Uploads of unannounced length are not served here.")
                })?
                .parse()
                .map_err(|_| bad("Invalid X-Upload-Content-Length."))?;
            let session = drive.start_session(user, target, &metadata, &mime, size)?;
            let path = match target {
                None => "files".to_owned(),
                Some(id) => format!("files/{id}"),
            };
            let location = format!("{}/upload/drive/v3/{path}?uploadType=resumable&upload_id={session}", drive.public());
            let mut answer = reply(200, "text/plain", Bytes::new());
            let value = HeaderValue::from_str(&location)
                .map_err(|_| DriveError::new(500, "internalError", "an upload address that is not a header"))?;
            answer.headers_mut().insert(header::LOCATION, value);
            Ok(answer)
        }
        other => Err(bad(format!(
            "uploadType {} is not one of multipart, media and resumable",
            other.unwrap_or("(none)")
        ))),
    }
}

/// `Content-Range: bytes FIRST-LAST/TOTAL`, or `bytes */TOTAL` for a
/// status question.
fn content_range(headers: &HeaderMap) -> Result<(Option<(u64, u64)>, u64)> {
    let text = header_text(headers, "content-range").ok_or_else(|| bad("A session request needs Content-Range."))?;
    let malformed = || bad(format!("Invalid Content-Range {text:?}."));
    let span = text.strip_prefix("bytes ").ok_or_else(malformed)?;
    let (range, total) = span.split_once('/').ok_or_else(malformed)?;
    let total: u64 = total.parse().map_err(|_| malformed())?;
    if range == "*" {
        return Ok((None, total));
    }
    let (first, last) = range.split_once('-').ok_or_else(malformed)?;
    let first: u64 = first.parse().map_err(|_| malformed())?;
    let last: u64 = last.parse().map_err(|_| malformed())?;
    if last < first || last >= total {
        return Err(malformed());
    }
    Ok((Some((first, last)), total))
}

fn session_put(drive: &Drive, user: &User, query: &HashMap<String, String>, headers: &HeaderMap, body: &[u8]) -> Result<Reply> {
    let session = query.get("upload_id").ok_or_else(|| bad("A session request needs upload_id."))?;
    let (range, total) = content_range(headers)?;
    if let Some((first, last)) = range
        && body.len() as u64 != last - first + 1
    {
        return Err(bad("The body is not the length Content-Range gives."));
    }
    match drive.put_session(user, session, range.map(|(first, _)| first), total, body)? {
        Session::Done(item) => Ok(json_reply(200, &drive.render(user, &item)?)),
        // "Resume Incomplete", with the bytes received so far: "If the
        // response doesn't have a Range header, no bytes have been
        // received" (upload guide).
        Session::Incomplete(received) => {
            let mut answer = reply(308, "text/plain", Bytes::new());
            if received > 0 {
                let range = HeaderValue::from_str(&format!("bytes=0-{}", received - 1))
                    .map_err(|_| DriveError::new(500, "internalError", "a Range header"))?;
                answer.headers_mut().insert(header::RANGE, range);
            }
            Ok(answer)
        }
    }
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|at| at + from)
}

/// A multipart/related upload body: JSON metadata first, the content second
/// with its own Content-Type (upload guide; RFC 2046 section 5.1).
fn multipart(content_type: &str, body: &[u8]) -> Result<(Value, String, Vec<u8>)> {
    let boundary = content_type
        .split(';')
        .map(str::trim)
        .find_map(|parameter| parameter.strip_prefix("boundary="))
        .map(|boundary| boundary.trim_matches('"'))
        .filter(|boundary| !boundary.is_empty())
        .ok_or_else(|| bad("A multipart upload needs a boundary."))?;
    let opening = format!("--{boundary}");
    let between = format!("\r\n--{boundary}");
    let malformed = || bad("Malformed multipart body.");
    let mut at = find(body, opening.as_bytes(), 0).ok_or_else(malformed)? + opening.len();
    let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        // After a delimiter, "--" closes the body and CRLF opens a part.
        match body.get(at..at + 2) {
            Some(b"--") => break,
            Some(b"\r\n") => at += 2,
            _ => return Err(malformed()),
        }
        let end = find(body, between.as_bytes(), at).ok_or_else(malformed)?;
        let part = &body[at..end];
        let (head, content) = if let Some(content) = part.strip_prefix(b"\r\n") {
            (String::new(), content)
        } else {
            let split = find(part, b"\r\n\r\n", 0).ok_or_else(malformed)?;
            (String::from_utf8_lossy(&part[..split]).into_owned(), &part[split + 4..])
        };
        parts.push((head, content.to_vec()));
        at = end + between.len();
    }
    let [(_, metadata), (head, content)] = <[(String, Vec<u8>); 2]>::try_from(parts)
        .map_err(|parts| bad(format!("A multipart upload has two parts, not {}.", parts.len())))?;
    let mime = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim().eq_ignore_ascii_case("content-type").then(|| value.trim().to_owned())
        })
        .unwrap_or_else(|| OCTET_STREAM.to_owned());
    Ok((json_body(&metadata)?, mime, content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_download_streams_the_file_whole_with_its_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blob");
        // Not a whole number of 64 KiB reads.
        let content: Vec<u8> = (0..200_007u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &content).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let reply = blob_reply("application/pdf", (file, content.len() as u64));
        assert_eq!(hyper::body::Body::size_hint(reply.body()).exact(), Some(200_007));
        assert_eq!(reply.headers()[header::CONTENT_TYPE], "application/pdf");
        let streamed = reply.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(streamed.as_ref(), content.as_slice());

        // A file shorter than its recorded length fails the download rather
        // than ending it early as if complete.
        let file = std::fs::File::open(&path).unwrap();
        let reply = blob_reply("application/pdf", (file, content.len() as u64 + 1));
        let error = reply.into_body().collect().await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_multipart_body_splits_into_metadata_and_content() {
        // The layout drive-api's `multipart_body` writes; the content holds
        // the boundary text, which only counts after a CRLF.
        let body = b"--b0\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{\"name\":\"a\"}\r\n--b0\r\nContent-Type: text/plain\r\n\r\nhi--b0 there\r\n--b0--";
        let (metadata, mime, content) = multipart("multipart/related; boundary=b0", body).unwrap();
        assert_eq!(metadata["name"], "a");
        assert_eq!(mime, "text/plain");
        assert_eq!(content, b"hi--b0 there");
        assert!(multipart("multipart/related", body).is_err(), "no boundary");
        assert!(multipart("multipart/related; boundary=b0", b"--b0\r\n\r\n{}\r\n--b0--").is_err(), "one part");
        assert!(multipart("multipart/related; boundary=b0", b"--b0\r\n\r\n{}").is_err(), "never closed");
    }

    #[test]
    fn a_client_id_comes_from_http_basic_as_rfc6749_encodes_it() {
        let mut headers = HeaderMap::new();
        let mut client = |value: &'static str| {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            basic_client(&headers)
        };
        // "google-api-python-client:" (requests-oauthlib's, no password).
        assert_eq!(client("Basic Z29vZ2xlLWFwaS1weXRob24tY2xpZW50Og==").as_deref(), Some("google-api-python-client"));
        // "a%20b:secret": the ID is form-encoded.
        assert_eq!(client("Basic YSUyMGI6c2VjcmV0").as_deref(), Some("a b"));
        assert_eq!(client("Bearer x"), None);
        assert_eq!(client("Basic !!"), None);
    }

    #[test]
    fn content_ranges_are_read_as_the_upload_guide_writes_them() {
        let mut headers = HeaderMap::new();
        let mut range = |text: &'static str| {
            headers.insert(header::CONTENT_RANGE, HeaderValue::from_static(text));
            content_range(&headers)
        };
        assert_eq!(range("bytes 0-8388607/9437184").unwrap(), (Some((0, 8_388_607)), 9_437_184));
        assert_eq!(range("bytes */9437184").unwrap(), (None, 9_437_184));
        assert!(range("bytes 5-4/10").is_err());
        assert!(range("bytes 0-10/10").is_err());
        assert!(range("items 0-1/2").is_err());
    }
}
