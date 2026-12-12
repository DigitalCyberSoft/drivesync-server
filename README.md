# drivesync-server

The server for [drivesync](https://github.com/DigitalCyberSoft/drivesync), the two-way Google Drive sync client for Linux. It answers the part of the Google Drive API v3 that drivesync sends, following Drive's rules, so drivesync can sync with a server you run instead of with Google: "for those who want the protocol but not the company".

It is in development, like drivesync. Nothing is released yet.

## What it does

- **Drive's requests, Drive's answers.** It answers the requests drivesync's Drive backend sends, plus `about.get`, in Drive v3's shapes:
    - listing, with the search terms drivesync uses (`mimeType`, `trashed`, `'ID' in parents`, owners, `sharedWithMe`, shortcut targets, modified and created times); a term whose rules Google's guides leave open is refused by name;
    - get and download;
    - creates and updates as metadata and as multipart, media and resumable uploads;
    - moves, generated IDs, revisions with `keepForever`, and the change feed;
    - trashing that reaches into folders, and restoring that brings back only what the folder took.

  Any other request is refused with Drive's `notImplemented` error.
- **Users, sign-in and sharing.** A server holds several people's accounts, each with its own My Drive. Sign-in is OAuth 2.0 at Google's paths: authorization code with PKCE, a loopback redirect, and refresh tokens that rotate, plus RFC 7009 revocation and RFC 8414 metadata. Users share files and folders with each other as Drive does in My Drive: reader, commenter, writer and owner, inherited down through folders.
- **Storage.** Users, items, revisions and the change log are kept in SQLite; each file's content is stored once per SHA-256.
- **TLS** from a CA of its own (`make-cert`). Without TLS, `serve` listens only on an address of this machine.
- **Credentials.** Passwords are stored as PBKDF2-HMAC-SHA256 with 600,000 iterations and a random 16-byte salt; authorization codes and tokens are stored as their SHA-256. The sign-in page cannot be framed.

## Status

Tested by its own tests (`cargo test`) and from drivesync's side:

- drivesync's conformance scenario sends the client's own Drive requests to Google, to drivesync's in-memory Drive and to this server; the latest runs found no difference among the three in its 19 steps.
- drivesync's tests start this server to check sign-in and token renewal.
- drivesync's multi-client runs sync several daemons through two of these servers. Google's own Python client (google-api-python-client) signs in, uploads, downloads and shares through it too.

Not yet:

- Shared drives (the list of shared drives is always empty), sharing with groups, domains or anyone with the link, and ownership transfer.
- Expiry of abandoned upload sessions, Drive's revision retention, and the pages behind `webViewLink`.
- A request body is read whole, up to 64 MiB.
- Google Docs, Sheets and Slides are made and converted by Google's editors; this server never holds them.

drivesync is the only client it claims to work with.

## Building

```sh
cargo build --release
```

This builds `target/release/drivesync-server`. You need Rust (edition 2024; built with Rust 1.100) and a C compiler, since SQLite and the TLS library are compiled from source.

## Running

```sh
drivesync-server make-cert --out certs --name drive.example.org      # a CA and a certificate; clients get certs/ca.pem
drivesync-server add-user --email ann@example.com --data /srv/drivesync
drivesync-server set-password --email ann@example.com --data /srv/drivesync   # reads the password from standard input
drivesync-server serve --data /srv/drivesync --listen 0.0.0.0:8443 --tls-cert certs/cert.pem --tls-key certs/key.pem
```

- `--data` is the folder holding the database and the stored files.
- `add-user` and `new-token` print a token for the user once; these administrator's tokens do not expire.
- A new password signs the user out of sign-ins made with the old one.
- `serve` stops on SIGTERM or Ctrl+C.

On each client, sign in with drivesync:

```sh
drivesync --server https://drive.example.org:8443 --server-ca ca.pem auth --account ann@example.com
```

It prints the sign-in page to open, then the `server` and `token_file` lines for the account in drivesync's `config.toml`; add `ca_file` for the CA. See [drivesync's README](https://github.com/DigitalCyberSoft/drivesync#readme).

## Design

The decisions and their evidence are in [drivesync's DESIGN.md](https://github.com/DigitalCyberSoft/drivesync/blob/main/DESIGN.md), section 4.8. The code's references to DESIGN.md, and to decisions such as Q24 or Q26, are to that file.

`src/time.rs` is a copy of drivesync's `crates/drive-api/src/time.rs`, the date conversions both sides use; a change to either belongs in both.

## License

The GNU General Public License, version 3: see [LICENSE](LICENSE).
