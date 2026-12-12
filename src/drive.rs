//! The server's Drive: users, items, revisions, the change log, issued IDs
//! and upload sessions in SQLite, file content by SHA-256 on disk. Its rules
//! are Drive's as the in-memory Drive (`sync_engine::memory`) models them
//! and Q24's conformance checks them against Google (DESIGN.md section
//! 4.8). This first part serves an item to its owner only; sharing comes
//! with sign-in.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use md5::Md5;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::query::Query;
use crate::share::{self, Role};
use crate::time;

pub const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
pub const SHORTCUT_MIME: &str = "application/vnd.google-apps.shortcut";
const OCTET_STREAM: &str = "application/octet-stream";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    root TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    hash TEXT PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id),
    created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY,
    owner INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    mime TEXT NOT NULL,
    parent TEXT,
    trashed INTEGER NOT NULL DEFAULT 0,
    explicitly_trashed INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL,
    modified_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    head TEXT,
    shortcut_target TEXT,
    properties TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS items_parent ON items(parent);
CREATE INDEX IF NOT EXISTS items_owner ON items(owner);
CREATE TABLE IF NOT EXISTS revisions (
    id TEXT PRIMARY KEY,
    item TEXT NOT NULL REFERENCES items(id),
    seq INTEGER NOT NULL,
    blob TEXT NOT NULL,
    size INTEGER NOT NULL,
    md5 TEXT NOT NULL,
    mime TEXT NOT NULL,
    modified_ms INTEGER NOT NULL,
    keep_forever INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS revisions_item ON revisions(item, seq);
CREATE TABLE IF NOT EXISTS issued_ids (
    id TEXT PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    user INTEGER NOT NULL,
    item TEXT NOT NULL,
    at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS changes_user ON changes(user, seq);
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user INTEGER NOT NULL REFERENCES users(id),
    target TEXT,
    metadata TEXT NOT NULL,
    mime TEXT NOT NULL,
    size INTEGER NOT NULL,
    received INTEGER NOT NULL,
    created_ms INTEGER NOT NULL
);
";

/// An error as Drive reports it: an HTTP status and the errors guide's
/// `reason`, which clients act on (drivesync's Q18 reads it).
#[derive(Debug)]
pub struct DriveError {
    pub status: u16,
    pub reason: &'static str,
    pub message: String,
}

pub type Result<T, E = DriveError> = std::result::Result<T, E>;

impl DriveError {
    pub fn new(status: u16, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            reason,
            message: message.into(),
        }
    }

    pub fn not_found(id: &str) -> Self {
        Self::new(404, "notFound", format!("File not found: {id}."))
    }

    pub(crate) fn bad(message: impl Into<String>) -> Self {
        Self::new(400, "invalid", message)
    }

    /// Drive's error body: `{"error": {"code", "message", "errors": [...]}}`.
    pub fn to_json(&self) -> Value {
        json!({
            "error": {
                "code": self.status,
                "message": self.message,
                "errors": [{ "message": self.message, "domain": "global", "reason": self.reason }],
            }
        })
    }
}

impl From<rusqlite::Error> for DriveError {
    fn from(error: rusqlite::Error) -> Self {
        Self::new(500, "internalError", format!("storage: {error}"))
    }
}

impl From<std::io::Error> for DriveError {
    fn from(error: std::io::Error) -> Self {
        Self::new(500, "internalError", format!("storage: {error}"))
    }
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub root: String,
}

/// Bytes stored once, named by their SHA-256.
#[derive(Clone, Debug)]
pub struct Blob {
    pub sha256: String,
    pub md5: String,
    pub size: u64,
}

/// New content for a create or an update.
pub struct Upload {
    pub blob: Blob,
    pub mime: String,
}

#[derive(Clone, Debug)]
pub struct Revision {
    pub id: String,
    pub blob: String,
    pub size: u64,
    pub md5: String,
    pub mime: String,
    pub modified_ms: i64,
    pub keep_forever: bool,
}

#[derive(Clone, Debug)]
pub struct Item {
    pub id: String,
    pub owner: i64,
    pub name: String,
    pub mime: String,
    pub parent: Option<String>,
    pub trashed: bool,
    pub explicitly_trashed: bool,
    pub version: i64,
    pub modified_ms: i64,
    pub created_ms: i64,
    pub shortcut_target: Option<String>,
    pub properties: Map<String, Value>,
    /// The current content of a file.
    pub head: Option<Revision>,
}

impl Item {
    pub fn is_folder(&self) -> bool {
        self.mime == FOLDER_MIME
    }

    fn is_shortcut(&self) -> bool {
        self.mime == SHORTCUT_MIME
    }
}

/// One page of the change log.
pub struct ChangesPage {
    /// Item IDs with their current state, `None` when no longer visible.
    pub changes: Vec<(String, Option<Item>)>,
    pub next_page: Option<String>,
    pub new_start: Option<String>,
}

/// Where a resumable session stands after a request.
pub enum Session {
    /// Bytes received so far.
    Incomplete(u64),
    Done(Box<Item>),
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
}

/// Random URL-safe text from the operating system's CSPRNG.
pub(crate) fn random_text<const N: usize>() -> Result<String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|error| DriveError::new(500, "internalError", format!("random: {error}")))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// 20 random decimal digits, the form of Drive's user permission IDs.
pub(crate) fn random_digits() -> Result<String> {
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).map_err(|error| DriveError::new(500, "internalError", format!("random: {error}")))?;
    Ok(bytes.iter().map(|byte| char::from(b'0' + byte % 10)).collect())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A byte count as SQLite stores integers (signed 64 bits).
fn stored(count: u64) -> Result<i64> {
    i64::try_from(count).map_err(|_| DriveError::bad(format!("{count} bytes is more than this server stores")))
}

fn counted(row: &rusqlite::Row, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn corrupt(what: &str, error: serde_json::Error) -> DriveError {
    DriveError::new(500, "internalError", format!("stored {what} unreadable: {error}"))
}

pub(crate) fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

pub struct Drive {
    db: Mutex<Connection>,
    blobs: PathBuf,
    uploads: PathBuf,
    /// The address clients reach this server at, for links and sessions.
    public: String,
}

impl Drive {
    pub fn open(data: &Path, public: &str) -> anyhow::Result<Self> {
        let blobs = data.join("blobs");
        let uploads = data.join("uploads");
        std::fs::create_dir_all(&blobs)?;
        std::fs::create_dir_all(&uploads)?;
        let db = Connection::open(data.join("server.sqlite"))?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.execute_batch(SCHEMA)?;
        crate::auth::migrate(&db)?;
        crate::share::migrate(&db)?;
        Ok(Self {
            db: Mutex::new(db),
            blobs,
            uploads,
            public: public.trim_end_matches('/').to_owned(),
        })
    }

    pub fn public(&self) -> &str {
        &self.public
    }

    pub(crate) fn with_tx<T>(&self, work: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| DriveError::new(500, "internalError", "storage lock poisoned"))?;
        let tx = db.transaction()?;
        let value = work(&tx)?;
        tx.commit()?;
        Ok(value)
    }

    /// Creates a user with an empty My Drive and returns a token for it.
    pub fn add_user(&self, email: &str) -> Result<String> {
        if !email.contains('@') || email.chars().any(char::is_whitespace) {
            return Err(DriveError::bad(format!("{email:?} is not an email address")));
        }
        let root = random_text::<24>()?;
        let token = random_text::<32>()?;
        self.with_tx(|tx| {
            let exists: Option<i64> = tx
                .query_row("SELECT id FROM users WHERE email = ?1", [email], |row| row.get(0))
                .optional()?;
            if exists.is_some() {
                return Err(DriveError::new(409, "duplicate", format!("{email} has an account already")));
            }
            tx.execute(
                "INSERT INTO users (email, root, permission_id) VALUES (?1, ?2, ?3)",
                params![email, root, random_digits()?],
            )?;
            let user = tx.last_insert_rowid();
            let now = now_ms();
            tx.execute(
                "INSERT INTO items (id, owner, name, mime, parent, version, modified_ms, created_ms)
                 VALUES (?1, ?2, 'My Drive', ?3, NULL, 1, ?4, ?4)",
                params![root, user, FOLDER_MIME, now],
            )?;
            tx.execute(
                "INSERT INTO tokens (hash, user, created_ms) VALUES (?1, ?2, ?3)",
                params![token_hash(&token), user, now],
            )?;
            Ok(())
        })?;
        Ok(token)
    }

    /// Another token for an existing user.
    pub fn new_token(&self, email: &str) -> Result<String> {
        let token = random_text::<32>()?;
        self.with_tx(|tx| {
            let user: Option<i64> = tx
                .query_row("SELECT id FROM users WHERE email = ?1", [email], |row| row.get(0))
                .optional()?;
            let user = user.ok_or_else(|| DriveError::new(404, "notFound", format!("no user {email}")))?;
            tx.execute(
                "INSERT INTO tokens (hash, user, created_ms) VALUES (?1, ?2, ?3)",
                params![token_hash(&token), user, now_ms()],
            )?;
            Ok(())
        })?;
        Ok(token)
    }

    /// The user an access token signs in: an administrator's, which does not
    /// expire, or one from sign-in, until its hour is up.
    pub fn user_for_token(&self, token: &str) -> Result<Option<User>> {
        self.with_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT users.id, users.email, users.root FROM tokens JOIN users ON users.id = tokens.user
                     WHERE tokens.hash = ?1 AND (tokens.expires_ms IS NULL OR tokens.expires_ms > ?2)",
                    params![token_hash(token), now_ms()],
                    |row| {
                        Ok(User {
                            id: row.get(0)?,
                            email: row.get(1)?,
                            root: row.get(2)?,
                        })
                    },
                )
                .optional()?)
        })
    }

    // Content.

    fn blob_path(&self, sha256: &str) -> PathBuf {
        self.blobs.join(&sha256[..2]).join(sha256)
    }

    /// Stores `bytes` under their SHA-256 (once, however often uploaded).
    pub fn store_bytes(&self, bytes: &[u8]) -> Result<Blob> {
        let blob = Blob {
            sha256: hex(&Sha256::digest(bytes)),
            md5: hex(&Md5::digest(bytes)),
            size: bytes.len() as u64,
        };
        let path = self.blob_path(&blob.sha256);
        if !path.exists() {
            let staged = self.uploads.join(format!("staged-{}", random_text::<12>()?));
            std::fs::write(&staged, bytes)?;
            self.place(&staged, &path)?;
        }
        Ok(blob)
    }

    /// Moves a finished upload file into the store under its SHA-256.
    fn store_file(&self, staged: &Path) -> Result<Blob> {
        let mut file = std::fs::File::open(staged)?;
        let (mut sha256, mut md5, mut size) = (Sha256::new(), Md5::new(), 0u64);
        let mut buffer = vec![0u8; 1 << 20];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            sha256.update(&buffer[..read]);
            md5.update(&buffer[..read]);
            size += read as u64;
        }
        let blob = Blob {
            sha256: hex(&sha256.finalize()),
            md5: hex(&md5.finalize()),
            size,
        };
        let path = self.blob_path(&blob.sha256);
        if path.exists() {
            std::fs::remove_file(staged)?;
        } else {
            self.place(staged, &path)?;
        }
        Ok(blob)
    }

    fn place(&self, staged: &Path, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::File::open(staged)?.sync_all()?;
        std::fs::rename(staged, path)?;
        Ok(())
    }

    /// A stored blob to stream, with its length. Blobs are never changed
    /// in place, and one opened stays readable until closed.
    pub fn open_blob(&self, sha256: &str) -> Result<(std::fs::File, u64)> {
        let file = std::fs::File::open(self.blob_path(sha256))?;
        let size = file.metadata()?.len();
        Ok((file, size))
    }

    // Reading items.

    fn resolve(user: &User, id: &str) -> String {
        if id == "root" { user.root.clone() } else { id.to_owned() }
    }

    fn load(tx: &Transaction, id: &str) -> Result<Option<Item>> {
        let row = tx
            .query_row(
                "SELECT id, owner, name, mime, parent, trashed, explicitly_trashed, version, modified_ms,
                        created_ms, head, shortcut_target, properties FROM items WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        Item {
                            id: row.get(0)?,
                            owner: row.get(1)?,
                            name: row.get(2)?,
                            mime: row.get(3)?,
                            parent: row.get(4)?,
                            trashed: row.get(5)?,
                            explicitly_trashed: row.get(6)?,
                            version: row.get(7)?,
                            modified_ms: row.get(8)?,
                            created_ms: row.get(9)?,
                            shortcut_target: row.get(11)?,
                            properties: Map::new(),
                            head: None,
                        },
                        row.get::<_, Option<String>>(10)?,
                        row.get::<_, String>(12)?,
                    ))
                },
            )
            .optional()?;
        let Some((mut item, head, properties)) = row else {
            return Ok(None);
        };
        item.properties = serde_json::from_str(&properties).map_err(|error| corrupt("properties", error))?;
        if let Some(head) = head {
            item.head = Self::revision(tx, &head)?;
        }
        Ok(Some(item))
    }

    fn revision(tx: &Transaction, id: &str) -> Result<Option<Revision>> {
        Ok(tx
            .query_row(
                "SELECT id, blob, size, md5, mime, modified_ms, keep_forever FROM revisions WHERE id = ?1",
                [id],
                |row| {
                    Ok(Revision {
                        id: row.get(0)?,
                        blob: row.get(1)?,
                        size: counted(row, 2)?,
                        md5: row.get(3)?,
                        mime: row.get(4)?,
                        modified_ms: row.get(5)?,
                        keep_forever: row.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    /// An item the user may see, with their role on it; Drive answers 404
    /// for one they may not.
    pub(crate) fn visible_as(tx: &Transaction, user: &User, id: &str) -> Result<(Item, Role)> {
        let id = Self::resolve(user, id);
        let Some(item) = Self::load(tx, &id)? else {
            return Err(DriveError::not_found(&id));
        };
        match share::role(tx, user, &item)? {
            Some(role) => Ok((item, role)),
            None => Err(DriveError::not_found(&id)),
        }
    }

    pub(crate) fn visible(tx: &Transaction, user: &User, id: &str) -> Result<Item> {
        Ok(Self::visible_as(tx, user, id)?.0)
    }

    pub fn get(&self, user: &User, id: &str) -> Result<Item> {
        self.with_tx(|tx| Self::visible(tx, user, id))
    }

    /// The user's items, trashed ones included, the root left out as
    /// files.list leaves it out. The page token is the last row read.
    /// The user's items in the order they were made, those `filter` (a
    /// files.list `q`) matches, a page at a time; the page token is the row
    /// of the page's last item, so filtering never shortens a page that has
    /// more behind it.
    pub fn list(
        &self,
        user: &User,
        page_token: Option<&str>,
        page_size: usize,
        filter: Option<&Query>,
    ) -> Result<(Vec<Item>, Option<String>)> {
        let after: i64 = match page_token {
            Some(token) => token.parse().map_err(|_| DriveError::bad(format!("Invalid page token {token:?}.")))?,
            None => 0,
        };
        self.with_tx(|tx| {
            let mut statement = tx.prepare(&format!(
                "{} SELECT rowid, id FROM items WHERE id IN (SELECT id FROM seen) AND id != ?2 AND rowid > ?3
                 ORDER BY rowid",
                share::VISIBLE
            ))?;
            let mut rows = statement.query(params![user.id, user.root, after])?;
            let mut emails: HashMap<i64, String> = HashMap::new();
            let mut owner_email = |owner: i64| -> Result<String> {
                if owner == user.id {
                    return Ok(user.email.clone());
                }
                if let Some(email) = emails.get(&owner) {
                    return Ok(email.clone());
                }
                let email: String = tx.query_row("SELECT email FROM users WHERE id = ?1", [owner], |row| row.get(0))?;
                emails.insert(owner, email.clone());
                Ok(email)
            };
            let mut items = Vec::new();
            let mut last = 0;
            while let Some(row) = rows.next()? {
                let (rowid, id): (i64, String) = (row.get(0)?, row.get(1)?);
                let Some(item) = Self::load(tx, &id)? else { continue };
                if let Some(query) = filter
                    && !query.matches(&item, user, &mut owner_email)?
                {
                    continue;
                }
                if items.len() == page_size {
                    // A match beyond the page: the next page starts after
                    // the page's last item.
                    return Ok((items, Some(last.to_string())));
                }
                items.push(item);
                last = rowid;
            }
            Ok((items, None))
        })
    }

    // Writing items.

    pub fn generate_ids(&self, user: &User, count: usize, kind: &str) -> Result<Vec<String>> {
        if !matches!(kind, "files" | "shortcuts") {
            return Err(DriveError::bad(format!("Invalid value for type: {kind}")));
        }
        if !(1..=1000).contains(&count) {
            return Err(DriveError::bad(format!("Invalid value for count: {count}")));
        }
        let ids = (0..count).map(|_| random_text::<24>()).collect::<Result<Vec<_>>>()?;
        self.with_tx(|tx| {
            for id in &ids {
                tx.execute(
                    "INSERT INTO issued_ids (id, user, kind) VALUES (?1, ?2, ?3)",
                    params![id, user.id, kind],
                )?;
            }
            Ok(())
        })?;
        Ok(ids)
    }

    /// A change of `item` for everyone who can see it now.
    fn change(tx: &Transaction, item: &Item) -> Result<()> {
        share::tell(tx, &share::audience(tx, item)?, &item.id)
    }

    /// A folder new items may go into: visible, not trashed, taking
    /// children, and the user's to add to (a writer's or the owner's).
    fn parent_folder(tx: &Transaction, user: &User, id: &str) -> Result<Item> {
        let (folder, role) = Self::visible_as(tx, user, id)?;
        if !folder.is_folder() || folder.trashed {
            return Err(DriveError::not_found(&folder.id));
        }
        if role < Role::Writer {
            return Err(share::insufficient());
        }
        Ok(folder)
    }

    /// Checks a create's metadata and returns what it would make.
    fn plan_create(tx: &Transaction, user: &User, metadata: &Value, content_mime: Option<&str>) -> Result<Item> {
        let mime = metadata
            .get("mimeType")
            .and_then(Value::as_str)
            .or(content_mime)
            .unwrap_or(OCTET_STREAM)
            .to_owned();
        let parents: Vec<&str> = match metadata.get("parents") {
            None => Vec::new(),
            Some(Value::Array(parents)) => parents.iter().filter_map(Value::as_str).collect(),
            Some(_) => return Err(DriveError::bad("parents must be a list")),
        };
        // "A file can only have one parent folder" (Files reference); none
        // given means the root of My Drive.
        let parent = match parents[..] {
            [] => "root",
            [parent] => parent,
            _ => return Err(DriveError::bad("A file can only have one parent folder.")),
        };
        let parent = Self::parent_folder(tx, user, parent)?;
        let shortcut = mime == SHORTCUT_MIME;
        let id = match metadata.get("id").and_then(Value::as_str) {
            Some(id) => {
                if Self::load(tx, id)?.is_some() {
                    return Err(DriveError::new(
                        409,
                        "fileIdInUse",
                        "A file already exists with the provided ID.",
                    ));
                }
                // Only an ID this user was given, for this type of item: on
                // a server several people share, a free choice of ID would
                // let one user take an ID another was given.
                let kind: Option<String> = tx
                    .query_row(
                        "SELECT kind FROM issued_ids WHERE id = ?1 AND user = ?2",
                        params![id, user.id],
                        |row| row.get(0),
                    )
                    .optional()?;
                match kind.as_deref() {
                    Some("shortcuts") if shortcut => {}
                    Some("files") if !shortcut => {}
                    Some(other) => {
                        return Err(DriveError::bad(format!(
                            "The provided ID was generated for {other}, not this type of item."
                        )));
                    }
                    None => return Err(DriveError::bad("The provided file ID is not usable.")),
                }
                id.to_owned()
            }
            None => random_text::<24>()?,
        };
        let shortcut_target = if shortcut {
            let target = metadata
                .pointer("/shortcutDetails/targetId")
                .and_then(Value::as_str)
                .ok_or_else(|| DriveError::bad("A shortcut needs shortcutDetails.targetId."))?;
            let target = Self::visible(tx, user, target)?;
            if target.is_shortcut() {
                return Err(DriveError::bad("A shortcut cannot point to another shortcut."));
            }
            Some(target.id)
        } else {
            None
        };
        if content_mime.is_some() && (mime == FOLDER_MIME || shortcut) {
            return Err(DriveError::bad("Folders and shortcuts have no content."));
        }
        let now = now_ms();
        let modified_ms = match metadata.get("modifiedTime").and_then(Value::as_str) {
            Some(text) => time::parse_ms(text).ok_or_else(|| DriveError::bad(format!("Invalid modifiedTime {text:?}.")))?,
            None => now,
        };
        let mut properties = Map::new();
        if let Some(Value::Object(given)) = metadata.get("properties") {
            for (key, value) in given {
                if let Value::String(text) = value {
                    properties.insert(key.clone(), Value::String(text.clone()));
                }
            }
        }
        Ok(Item {
            id,
            owner: user.id,
            name: metadata
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Untitled")
                .to_owned(),
            mime,
            parent: Some(parent.id),
            trashed: false,
            explicitly_trashed: false,
            version: 1,
            modified_ms,
            created_ms: now,
            shortcut_target,
            properties,
            head: None,
        })
    }

    fn add_revision(tx: &Transaction, item: &Item, upload: &Upload, modified_ms: i64) -> Result<Revision> {
        let seq: i64 = tx.query_row(
            "SELECT IFNULL(MAX(seq), 0) + 1 FROM revisions WHERE item = ?1",
            [&item.id],
            |row| row.get(0),
        )?;
        let revision = Revision {
            id: random_text::<18>()?,
            blob: upload.blob.sha256.clone(),
            size: upload.blob.size,
            md5: upload.blob.md5.clone(),
            mime: upload.mime.clone(),
            modified_ms,
            keep_forever: false,
        };
        tx.execute(
            "INSERT INTO revisions (id, item, seq, blob, size, md5, mime, modified_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                revision.id,
                item.id,
                seq,
                revision.blob,
                stored(revision.size)?,
                revision.md5,
                revision.mime,
                revision.modified_ms
            ],
        )?;
        Ok(revision)
    }

    fn save(tx: &Transaction, item: &Item) -> Result<()> {
        tx.execute(
            "INSERT INTO items (id, owner, name, mime, parent, trashed, explicitly_trashed, version, modified_ms,
                                created_ms, head, shortcut_target, properties)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET name = ?3, mime = ?4, parent = ?5, trashed = ?6,
                 explicitly_trashed = ?7, version = ?8, modified_ms = ?9, head = ?11, properties = ?13",
            params![
                item.id,
                item.owner,
                item.name,
                item.mime,
                item.parent,
                item.trashed,
                item.explicitly_trashed,
                item.version,
                item.modified_ms,
                item.created_ms,
                item.head.as_ref().map(|head| head.id.clone()),
                item.shortcut_target,
                Value::Object(item.properties.clone()).to_string(),
            ],
        )?;
        Self::change(tx, item)
    }

    pub fn create(&self, user: &User, metadata: &Value, upload: Option<Upload>) -> Result<Item> {
        self.with_tx(|tx| {
            let mut item = Self::plan_create(tx, user, metadata, upload.as_ref().map(|upload| upload.mime.as_str()))?;
            tx.execute("DELETE FROM issued_ids WHERE id = ?1", [&item.id])?;
            if let Some(upload) = &upload {
                Self::save(tx, &item)?;
                item.head = Some(Self::add_revision(tx, &item, upload, item.modified_ms)?);
            }
            Self::save(tx, &item)?;
            Ok(item)
        })
    }

    fn descendants(tx: &Transaction, id: &str) -> Result<Vec<String>> {
        let mut statement = tx.prepare(
            "WITH RECURSIVE below(id) AS (
                 SELECT id FROM items WHERE parent = ?1
                 UNION ALL SELECT items.id FROM items JOIN below ON items.parent = below.id)
             SELECT id FROM below",
        )?;
        let ids = statement
            .query_map([id], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(ids)
    }

    /// Trashing reaches what is inside a folder too: Drive's `trashed` is
    /// "either explicitly or from a trashed parent folder". Drive applied it
    /// to the contents later (Q24, 2026-12-03); this server applies it
    /// at once, the state Drive ends in. Restoring brings back what the
    /// folder took with it, not what was trashed on its own.
    fn set_trashed(tx: &Transaction, item: &mut Item, trashed: bool) -> Result<()> {
        item.trashed = trashed;
        item.explicitly_trashed = trashed;
        for id in Self::descendants(tx, &item.id)? {
            let Some(mut inside) = Self::load(tx, &id)? else { continue };
            let changes = if trashed { !inside.trashed } else { inside.trashed && !inside.explicitly_trashed };
            if changes {
                inside.trashed = trashed;
                inside.version += 1;
                Self::save(tx, &inside)?;
            }
        }
        Ok(())
    }

    /// files.update: metadata, a move by `addParents` and `removeParents`,
    /// trashing, and new content, in one revision of the item.
    pub fn update(
        &self,
        user: &User,
        id: &str,
        metadata: &Value,
        add_parent: Option<&str>,
        remove_parent: Option<&str>,
        upload: Option<Upload>,
    ) -> Result<Item> {
        self.with_tx(|tx| {
            let (mut item, role) = Self::visible_as(tx, user, id)?;
            let before = share::audience(tx, &item)?;
            let now = now_ms();
            let sent_time = match metadata.get("modifiedTime").and_then(Value::as_str) {
                Some(text) => Some(time::parse_ms(text).ok_or_else(|| DriveError::bad(format!("Invalid modifiedTime {text:?}.")))?),
                None => None,
            };
            // What each role may do (share.rs): writers edit, the owner
            // alone trashes and moves.
            let edits = ["name", "properties", "modifiedTime"].iter().any(|key| metadata.get(key).is_some()) || upload.is_some();
            let trashes = metadata.get("trashed").and_then(Value::as_bool).is_some_and(|trashed| trashed != item.trashed);
            let moves = add_parent.is_some() || remove_parent.is_some();
            if (edits && role < Role::Writer) || ((trashes || moves) && role < Role::Owner) {
                return Err(share::insufficient());
            }
            let (to, from) = match (add_parent, remove_parent) {
                (None, None) => (None, None),
                (Some(to), Some(from)) => (Some(to), Some(from)),
                // One parent per file: adding one without removing the old
                // one would make two.
                (Some(_), None) => {
                    return Err(DriveError::new(
                        403,
                        "cannotAddParent",
                        "Increasing the number of parents is not allowed.",
                    ));
                }
                (None, Some(_)) => {
                    return Err(DriveError::bad(
                        "A file keeps one parent folder: move it with addParents and removeParents together.",
                    ));
                }
            };
            if let (Some(to), Some(from)) = (to, from) {
                let from = Self::resolve(user, from);
                if item.parent.as_deref() != Some(from.as_str()) {
                    return Err(DriveError::bad(format!("{} is not in {from}", item.id)));
                }
                let folder = Self::parent_folder(tx, user, to)?;
                // A folder cannot go into itself or a folder inside it.
                let mut at = Some(folder.id.clone());
                while let Some(current) = at {
                    if current == item.id {
                        return Err(DriveError::bad(format!("{} lies inside {}", folder.id, item.id)));
                    }
                    at = Self::load(tx, &current)?.and_then(|above| above.parent);
                }
                item.parent = Some(folder.id);
            }
            if let Some(name) = metadata.get("name").and_then(Value::as_str) {
                item.name = name.to_owned();
                // Observed on Drive: a rename sets modifiedTime to the time
                // of the rename; a move between folders does not.
                item.modified_ms = now;
            }
            if let Some(Value::Object(given)) = metadata.get("properties") {
                for (key, value) in given {
                    match value {
                        // "Entries with null values are cleared in update
                        // and copy requests" (Files reference).
                        Value::Null => {
                            item.properties.remove(key);
                        }
                        Value::String(text) => {
                            item.properties.insert(key.clone(), Value::String(text.clone()));
                        }
                        _ => return Err(DriveError::bad(format!("property {key} must be text"))),
                    }
                }
            }
            if let Some(upload) = &upload {
                if item.is_folder() || item.is_shortcut() {
                    return Err(DriveError::bad("Folders and shortcuts have no content."));
                }
                item.modified_ms = sent_time.unwrap_or(now);
                item.head = Some(Self::add_revision(tx, &item, upload, item.modified_ms)?);
            }
            if let Some(time) = sent_time {
                item.modified_ms = time;
            }
            match metadata.get("trashed").and_then(Value::as_bool) {
                Some(trashed) if trashed != item.trashed => Self::set_trashed(tx, &mut item, trashed)?,
                _ => {}
            }
            item.version += 1;
            Self::save(tx, &item)?;
            if moves {
                // Who sees the item and what is inside may change with the
                // folder above: everyone who saw it before or does now hears
                // of each, and those who no longer can read it as gone.
                let mut told = before;
                told.extend(share::audience(tx, &item)?);
                share::tell(tx, &told, &item.id)?;
                for inside in Self::descendants(tx, &item.id)? {
                    share::tell(tx, &told, &inside)?;
                }
            }
            Ok(item)
        })
    }

    // Revisions.

    pub fn revisions(&self, user: &User, id: &str) -> Result<Vec<Revision>> {
        self.with_tx(|tx| {
            let item = Self::visible(tx, user, id)?;
            let mut statement = tx.prepare("SELECT id FROM revisions WHERE item = ?1 ORDER BY seq")?;
            let ids = statement
                .query_map([&item.id], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            let mut revisions = Vec::new();
            for revision in ids {
                revisions.extend(Self::revision(tx, &revision)?);
            }
            Ok(revisions)
        })
    }

    fn item_revision(tx: &Transaction, user: &User, id: &str, revision: &str) -> Result<Revision> {
        let item = Self::visible(tx, user, id)?;
        let belongs: Option<String> = tx
            .query_row("SELECT item FROM revisions WHERE id = ?1", [revision], |row| row.get(0))
            .optional()?;
        match belongs {
            Some(owner) if owner == item.id => Self::revision(tx, revision)?
                .ok_or_else(|| DriveError::new(404, "notFound", format!("Revision not found: {revision}."))),
            _ => Err(DriveError::new(404, "notFound", format!("Revision not found: {revision}."))),
        }
    }

    pub fn get_revision(&self, user: &User, id: &str, revision: &str) -> Result<Revision> {
        self.with_tx(|tx| Self::item_revision(tx, user, id, revision))
    }

    pub fn keep_forever(&self, user: &User, id: &str, revision: &str, keep: bool) -> Result<Revision> {
        self.with_tx(|tx| {
            if Self::visible_as(tx, user, id)?.1 < Role::Writer {
                return Err(share::insufficient());
            }
            let mut found = Self::item_revision(tx, user, id, revision)?;
            tx.execute("UPDATE revisions SET keep_forever = ?1 WHERE id = ?2", params![keep, revision])?;
            found.keep_forever = keep;
            Ok(found)
        })
    }

    // The change log.

    pub fn start_token(&self) -> Result<String> {
        self.with_tx(|tx| {
            let next: i64 = tx.query_row("SELECT IFNULL(MAX(seq), 0) + 1 FROM changes", [], |row| row.get(0))?;
            Ok(next.to_string())
        })
    }

    /// The user's changes from `token` on, each item once at its current
    /// state, as the in-memory Drive's feed gives them.
    pub fn changes(&self, user: &User, token: &str, page_size: usize) -> Result<ChangesPage> {
        let start: i64 = token
            .parse()
            .map_err(|_| DriveError::bad(format!("Invalid page token {token:?}.")))?;
        self.with_tx(|tx| {
            let mut statement = tx.prepare(
                "SELECT seq, item FROM changes WHERE user = ?1 AND seq >= ?2 ORDER BY seq LIMIT ?3",
            )?;
            let rows: Vec<(i64, String)> = statement
                .query_map(params![user.id, start, page_size as i64 + 1], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let more = rows.len() > page_size;
            let rows = &rows[..rows.len().min(page_size)];
            let mut seen = HashSet::new();
            let mut changes = Vec::new();
            for (_, id) in rows.iter().rev() {
                if !seen.insert(id.clone()) {
                    continue;
                }
                // Gone for this user once they can no longer see it.
                let item = match Self::load(tx, id)? {
                    Some(item) if share::role(tx, user, &item)?.is_some() => Some(item),
                    _ => None,
                };
                changes.push((id.clone(), item));
            }
            changes.reverse();
            let (next_page, new_start) = if more {
                (rows.last().map(|(seq, _)| (seq + 1).to_string()), None)
            } else {
                let next: i64 = tx.query_row("SELECT IFNULL(MAX(seq), 0) + 1 FROM changes", [], |row| row.get(0))?;
                (None, Some(next.max(start).to_string()))
            };
            Ok(ChangesPage {
                changes,
                next_page,
                new_start,
            })
        })
    }

    // Resumable uploads.

    /// Opens a session for a create (`target` None) or an update after
    /// checking what it will do, as far as that can be known before the
    /// content arrives.
    pub fn start_session(&self, user: &User, target: Option<&str>, metadata: &Value, mime: &str, size: u64) -> Result<String> {
        let session = random_text::<24>()?;
        self.with_tx(|tx| {
            let target = match target {
                None => {
                    Self::plan_create(tx, user, metadata, Some(mime))?;
                    None
                }
                Some(id) => {
                    let (item, role) = Self::visible_as(tx, user, id)?;
                    if item.is_folder() || item.is_shortcut() {
                        return Err(DriveError::bad("Folders and shortcuts have no content."));
                    }
                    if role < Role::Writer {
                        return Err(share::insufficient());
                    }
                    Some(item.id)
                }
            };
            tx.execute(
                "INSERT INTO sessions (id, user, target, metadata, mime, size, received, created_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)",
                params![session, user.id, target, metadata.to_string(), mime, stored(size)?, now_ms()],
            )?;
            Ok(())
        })?;
        std::fs::File::create(self.uploads.join(&session))?;
        Ok(session)
    }

    /// One request to a session: `first` is where `bytes` start, `None`
    /// for a status question (`Content-Range: bytes */size`).
    pub fn put_session(&self, user: &User, session: &str, first: Option<u64>, total: u64, bytes: &[u8]) -> Result<Session> {
        type Row = (i64, Option<String>, String, String, u64, u64);
        let row: Option<Row> = self.with_tx(|tx| {
            Ok(tx
                .query_row(
                    "SELECT user, target, metadata, mime, size, received FROM sessions WHERE id = ?1",
                    [session],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, counted(row, 4)?, counted(row, 5)?)),
                )
                .optional()?)
        })?;
        // "a 404 Not Found response means the upload session has expired"
        // (upload guide).
        let Some((owner, target, metadata, mime, size, mut received)) = row.filter(|row| row.0 == user.id) else {
            return Err(DriveError::new(404, "notFound", "The upload session does not exist or expired."));
        };
        if total != size {
            return Err(DriveError::bad(format!("The upload is {size} bytes, not {total}.")));
        }
        let path = self.uploads.join(session);
        if let Some(first) = first
            && first == received
            && !bytes.is_empty()
        {
            if received + bytes.len() as u64 > size {
                return Err(DriveError::bad("The upload is longer than announced."));
            }
            let mut file = OpenOptions::new().append(true).open(&path)?;
            file.write_all(bytes)?;
            file.sync_data()?;
            received += bytes.len() as u64;
            self.with_tx(|tx| {
                tx.execute("UPDATE sessions SET received = ?1 WHERE id = ?2", params![stored(received)?, session])?;
                Ok(())
            })?;
        }
        if received < size {
            return Ok(Session::Incomplete(received));
        }
        let blob = self.store_file(&path)?;
        let metadata: Value = serde_json::from_str(&metadata).map_err(|error| corrupt("session metadata", error))?;
        let user = User {
            id: owner,
            ..user.clone()
        };
        let upload = Upload { blob, mime };
        let item = match target {
            None => self.create(&user, &metadata, Some(upload))?,
            Some(id) => self.update(&user, &id, &metadata, None, None, Some(upload))?,
        };
        self.with_tx(|tx| {
            tx.execute("DELETE FROM sessions WHERE id = ?1", [session])?;
            Ok(())
        })?;
        Ok(Session::Done(Box::new(item)))
    }

    // Rendering.

    /// What the user may do with an item, by their role on it. For the
    /// owner, as Drive answered its owner (Q24 conformance,
    /// 2026-12-03): only a folder takes children, and a shortcut itself is
    /// not downloadable; for others, the roles table (share.rs).
    fn capabilities(item: &Item, role: Role) -> Value {
        let writes = role >= Role::Writer;
        json!({
            "canEdit": writes,
            "canDownload": !item.is_shortcut(),
            "canTrash": role == Role::Owner,
            "canRename": writes,
            "canAddChildren": item.is_folder() && writes,
        })
    }

    /// The File resource as `user` sees it. Every field is sent whatever
    /// `fields` asks for: a superset, which clients reading a subset accept.
    pub fn render(&self, user: &User, item: &Item) -> Result<Value> {
        self.with_tx(|tx| self.render_in(tx, user, item))
    }

    /// `render` for several items, in one transaction.
    pub fn render_all(&self, user: &User, items: &[Item]) -> Result<Vec<Value>> {
        self.with_tx(|tx| items.iter().map(|item| self.render_in(tx, user, item)).collect())
    }

    fn render_in(&self, tx: &Transaction, user: &User, item: &Item) -> Result<Value> {
        let role = share::role(tx, user, item)?.ok_or_else(|| DriveError::not_found(&item.id))?;
        let (owner_email, owner_permission): (String, String) = tx.query_row(
            "SELECT email, permission_id FROM users WHERE id = ?1",
            [item.owner],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut file = json!({
            "kind": "drive#file",
            "id": item.id,
            "name": item.name,
            "mimeType": item.mime,
            "trashed": item.trashed,
            "explicitlyTrashed": item.explicitly_trashed,
            "version": item.version.to_string(),
            "modifiedTime": time::format_ms(item.modified_ms),
            "createdTime": time::format_ms(item.created_ms),
            "capabilities": Self::capabilities(item, role),
            "shared": share::is_shared(tx, item)?,
            "ownedByMe": item.owner == user.id,
            "owners": [{
                "kind": "drive#user",
                "emailAddress": owner_email,
                "permissionId": owner_permission,
                "me": item.owner == user.id,
            }],
            "properties": item.properties,
        });
        if let Some(at) = share::shared_with_me_ms(tx, user, item)? {
            file["sharedWithMeTime"] = Value::from(time::format_ms(at));
        }
        if let Some(parent) = &item.parent {
            file["parents"] = json!([parent]);
        }
        if let Some(head) = &item.head {
            file["size"] = Value::from(head.size.to_string());
            file["md5Checksum"] = Value::from(head.md5.clone());
            file["sha256Checksum"] = Value::from(head.blob.clone());
            file["headRevisionId"] = Value::from(head.id.clone());
            file["webViewLink"] = Value::from(format!("{}/file/d/{}/view", self.public, item.id));
        } else if item.is_folder() {
            file["webViewLink"] = Value::from(format!("{}/drive/folders/{}", self.public, item.id));
        }
        if let Some(target) = &item.shortcut_target {
            file["shortcutDetails"] = json!({ "targetId": target });
        }
        Ok(file)
    }

    pub fn render_revision(revision: &Revision) -> Value {
        json!({
            "kind": "drive#revision",
            "id": revision.id,
            "mimeType": revision.mime,
            "modifiedTime": time::format_ms(revision.modified_ms),
            "keepForever": revision.keep_forever,
            "md5Checksum": revision.md5,
            "size": revision.size.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive() -> (tempfile::TempDir, Drive, User) {
        let dir = tempfile::tempdir().unwrap();
        let drive = Drive::open(dir.path(), "http://127.0.0.1:1").unwrap();
        let token = drive.add_user("ann@example.org").unwrap();
        let user = drive.user_for_token(&token).unwrap().unwrap();
        (dir, drive, user)
    }

    #[test]
    fn a_token_names_its_user_and_a_wrong_one_nobody() {
        let (_dir, drive, user) = drive();
        assert_eq!(user.email, "ann@example.org");
        assert!(drive.user_for_token("not a token").unwrap().is_none());
        assert_eq!(drive.add_user("ANN@example.org").unwrap_err().status, 409);
        let second = drive.new_token("ann@example.org").unwrap();
        assert_eq!(drive.user_for_token(&second).unwrap().unwrap().id, user.id);
    }

    #[test]
    fn ids_must_be_generated_for_the_user_and_the_type() {
        let (_dir, drive, user) = drive();
        let other = drive.add_user("ben@example.org").unwrap();
        let ben = drive.user_for_token(&other).unwrap().unwrap();
        let file = drive.generate_ids(&user, 1, "files").unwrap().remove(0);
        let link = drive.generate_ids(&user, 1, "shortcuts").unwrap().remove(0);
        let folder = |id: &str| json!({ "id": id, "name": "f", "mimeType": FOLDER_MIME });
        assert_eq!(drive.create(&ben, &folder(&file), None).unwrap_err().status, 400, "Ann's ID, not Ben's");
        assert_eq!(drive.create(&user, &folder(&link), None).unwrap_err().status, 400, "a shortcut ID");
        assert_eq!(drive.create(&user, &folder("made-up"), None).unwrap_err().status, 400);
        drive.create(&user, &folder(&file), None).unwrap();
        assert_eq!(drive.create(&user, &folder(&file), None).unwrap_err().reason, "fileIdInUse");
    }

    #[test]
    fn trashing_a_folder_reaches_inside_and_restoring_brings_back_only_that() {
        let (_dir, drive, user) = drive();
        let folder = drive.create(&user, &json!({ "name": "f", "mimeType": FOLDER_MIME }), None).unwrap();
        let blob = drive.store_bytes(b"hello").unwrap();
        let upload = |blob: &Blob| Upload {
            blob: blob.clone(),
            mime: "text/plain".into(),
        };
        let inside = drive
            .create(&user, &json!({ "name": "a.txt", "parents": [folder.id] }), Some(upload(&blob)))
            .unwrap();
        let alone = drive
            .create(&user, &json!({ "name": "b.txt", "parents": [folder.id] }), Some(upload(&blob)))
            .unwrap();
        drive.update(&user, &alone.id, &json!({ "trashed": true }), None, None, None).unwrap();
        drive.update(&user, &folder.id, &json!({ "trashed": true }), None, None, None).unwrap();
        assert!(drive.get(&user, &inside.id).unwrap().trashed);
        drive.update(&user, &folder.id, &json!({ "trashed": false }), None, None, None).unwrap();
        assert!(!drive.get(&user, &inside.id).unwrap().trashed, "came back with its folder");
        assert!(drive.get(&user, &alone.id).unwrap().trashed, "trashed on its own, stays");
    }

    #[test]
    fn the_change_log_gives_each_item_once_at_its_newest() {
        let (_dir, drive, user) = drive();
        let start = drive.start_token().unwrap();
        let folder = drive.create(&user, &json!({ "name": "f", "mimeType": FOLDER_MIME }), None).unwrap();
        drive.update(&user, &folder.id, &json!({ "name": "g" }), None, None, None).unwrap();
        let page = drive.changes(&user, &start, 100).unwrap();
        assert_eq!(page.changes.len(), 1);
        assert_eq!(page.changes[0].1.as_ref().unwrap().name, "g");
        assert!(page.next_page.is_none());
        let again = drive.changes(&user, page.new_start.as_deref().unwrap(), 100).unwrap();
        assert!(again.changes.is_empty());
        let other = drive.add_user("ben@example.org").unwrap();
        let ben = drive.user_for_token(&other).unwrap().unwrap();
        assert!(drive.changes(&ben, &start, 100).unwrap().changes.is_empty(), "Ann's changes are hers");
    }

    #[test]
    fn a_filtered_listing_pages_through_every_match_and_no_other() {
        let (_dir, drive, user) = drive();
        let blob = drive.store_bytes(b"x").unwrap();
        let mut folders = Vec::new();
        // Folders between files, so a page of rows is never a page of
        // matches.
        for n in 0..7 {
            let made = drive.create(&user, &json!({ "name": format!("f{n}"), "mimeType": FOLDER_MIME }), None).unwrap();
            folders.push(made.id);
            for k in 0..3 {
                let upload = Upload {
                    blob: blob.clone(),
                    mime: "text/plain".into(),
                };
                drive.create(&user, &json!({ "name": format!("x{n}{k}") }), Some(upload)).unwrap();
            }
        }
        drive.update(&user, &folders[6], &json!({ "trashed": true }), None, None, None).unwrap();
        let query = crate::query::parse(&format!("mimeType = '{FOLDER_MIME}' and trashed = false")).unwrap();
        let (mut seen, mut token, mut pages) = (Vec::new(), None::<String>, 0);
        loop {
            let (items, next) = drive.list(&user, token.as_deref(), 2, Some(&query)).unwrap();
            assert!(items.len() == 2 || next.is_none(), "only the last page is short");
            seen.extend(items.into_iter().map(|item| item.id));
            pages += 1;
            match next {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, folders[..6], "every untrashed folder, in order, once");
        assert_eq!(pages, 3);
        let (all, next) = drive.list(&user, None, 100, None).unwrap();
        assert_eq!((all.len(), next), (28, None), "no filter: every item, trashed ones too");
    }
}
