//! Sharing (DESIGN.md section 4.8), as Drive does it in My Drive, with
//! users of this server: a permission gives a user a role on an item and
//! on everything inside it ("permissions propagate downward", the sharing
//! guide), and one cannot be lowered below what a folder above gives. Roles
//! rank reader, commenter, writer, owner (the roles table): a writer adds,
//! edits and shares; only the owner trashes an item in My Drive. The owner
//! of a folder keeps writing what others add inside it, since an item has
//! one owner. A change reaches everyone who can see the item, and one who
//! no longer can is told it is gone.
//!
//! This server's own rules where Drive's are not pinned down here: only an
//! item's owner moves it; sharing is with users of this server by address
//! (`type` user); groups, domains, anyone-with-the-link and ownership
//! transfer are answered 501.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use crate::drive::{Drive, DriveError, Item, Result, User, now_ms, random_digits};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Reader,
    Commenter,
    Writer,
    Owner,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Reader => "reader",
            Role::Commenter => "commenter",
            Role::Writer => "writer",
            Role::Owner => "owner",
        }
    }

    /// The roles a permission grants here.
    fn granted(text: &str) -> Option<Self> {
        match text {
            "reader" => Some(Role::Reader),
            "commenter" => Some(Role::Commenter),
            "writer" => Some(Role::Writer),
            _ => None,
        }
    }
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS permissions (
    item TEXT NOT NULL REFERENCES items(id),
    user INTEGER NOT NULL REFERENCES users(id),
    role TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY (item, user)
);
CREATE INDEX IF NOT EXISTS permissions_user ON permissions(user);
";

/// Adds the permissions table, and to each user the permission ID Drive
/// gives a user once for all files (`about.user.permissionId`).
pub(crate) fn migrate(db: &Connection) -> anyhow::Result<()> {
    db.execute_batch(SCHEMA)?;
    let present = db
        .prepare("SELECT 1 FROM pragma_table_info('users') WHERE name = 'permission_id'")?
        .exists([])?;
    if !present {
        db.execute_batch("ALTER TABLE users ADD COLUMN permission_id TEXT")?;
    }
    let missing: Vec<i64> = db
        .prepare("SELECT id FROM users WHERE permission_id IS NULL")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for user in missing {
        db.execute(
            "UPDATE users SET permission_id = ?1 WHERE id = ?2",
            params![random_digits().map_err(|error| anyhow::anyhow!(error.message))?, user],
        )?;
    }
    Ok(())
}

pub(crate) fn insufficient() -> DriveError {
    DriveError::new(403, "insufficientFilePermissions", "The user does not have sufficient permissions for this file.")
}

/// Folders above an item, nearest first: (ID, owner).
fn above(tx: &Transaction, item: &Item) -> Result<Vec<(String, i64)>> {
    let mut chain = Vec::new();
    let mut next = item.parent.clone();
    while let Some(id) = next {
        let row: Option<(i64, Option<String>)> = tx
            .query_row("SELECT owner, parent FROM items WHERE id = ?1", [&id], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        let Some((owner, parent)) = row else { break };
        // Moves never make a cycle; a corrupt database must not loop.
        if chain.len() > 10_000 {
            return Err(DriveError::new(500, "internalError", "the folder chain above an item does not end"));
        }
        chain.push((id, owner));
        next = parent;
    }
    Ok(chain)
}

fn direct(tx: &Transaction, item: &str, user: i64) -> Result<Option<(Role, i64)>> {
    let row: Option<(String, i64)> = tx
        .query_row(
            "SELECT role, created_ms FROM permissions WHERE item = ?1 AND user = ?2",
            params![item, user],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(row.and_then(|(role, at)| Role::granted(&role).map(|role| (role, at))))
}

/// The role `user` has on `item`, if any.
pub(crate) fn role(tx: &Transaction, user: &User, item: &Item) -> Result<Option<Role>> {
    if item.owner == user.id {
        return Ok(Some(Role::Owner));
    }
    let mut best = direct(tx, &item.id, user.id)?.map(|(role, _)| role);
    for (folder, owner) in above(tx, item)? {
        if owner == user.id {
            best = best.max(Some(Role::Writer));
        }
        best = best.max(direct(tx, &folder, user.id)?.map(|(role, _)| role));
    }
    Ok(best)
}

/// Everyone who can see `item`: its owner, the owners of the folders above
/// it, and everyone a permission on it or above names.
pub(crate) fn audience(tx: &Transaction, item: &Item) -> Result<BTreeSet<i64>> {
    let mut users = BTreeSet::from([item.owner]);
    let permitted = |id: &str, users: &mut BTreeSet<i64>| -> Result<()> {
        let mut statement = tx.prepare_cached("SELECT user FROM permissions WHERE item = ?1")?;
        for user in statement.query_map([id], |row| row.get::<_, i64>(0))? {
            users.insert(user?);
        }
        Ok(())
    };
    permitted(&item.id, &mut users)?;
    for (folder, owner) in above(tx, item)? {
        users.insert(owner);
        permitted(&folder, &mut users)?;
    }
    Ok(users)
}

/// Drive's `shared`: a permission on the item or a folder above gives it to
/// someone besides its owner.
pub(crate) fn is_shared(tx: &Transaction, item: &Item) -> Result<bool> {
    Ok(audience(tx, item)?.len() > 1)
}

/// Drive's `sharedWithMeTime`: when the item itself was shared with `user`,
/// who does not own it. Items reached through a shared folder have none.
pub(crate) fn shared_with_me_ms(tx: &Transaction, user: &User, item: &Item) -> Result<Option<i64>> {
    if item.owner == user.id {
        return Ok(None);
    }
    Ok(direct(tx, &item.id, user.id)?.map(|(_, at)| at))
}

/// The IDs a listing for `user` covers, as a SQL fragment over `?1` (the
/// user): what they own, what is shared with them, and everything inside
/// either.
pub(crate) const VISIBLE: &str = "WITH RECURSIVE seen(id) AS (
        SELECT id FROM items WHERE owner = ?1
        UNION SELECT item FROM permissions WHERE user = ?1
        UNION SELECT items.id FROM items JOIN seen ON items.parent = seen.id)";

/// Records a change of `item` for each of `users`.
pub(crate) fn tell(tx: &Transaction, users: &BTreeSet<i64>, item: &str) -> Result<()> {
    let at = now_ms();
    for user in users {
        tx.execute("INSERT INTO changes (user, item, at_ms) VALUES (?1, ?2, ?3)", params![user, item, at])?;
    }
    Ok(())
}

fn subtree(tx: &Transaction, id: &str) -> Result<Vec<String>> {
    let mut statement = tx.prepare(
        "WITH RECURSIVE below(id) AS (
             SELECT ?1 UNION ALL SELECT items.id FROM items JOIN below ON items.parent = below.id)
         SELECT id FROM below",
    )?;
    let ids = statement
        .query_map([id], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    Ok(ids)
}

struct Person {
    id: i64,
    email: String,
    permission_id: String,
}

fn person(tx: &Transaction, id: i64) -> Result<Person> {
    Ok(tx.query_row("SELECT id, email, permission_id FROM users WHERE id = ?1", [id], |row| {
        Ok(Person {
            id: row.get(0)?,
            email: row.get(1)?,
            permission_id: row.get(2)?,
        })
    })?)
}

fn render(person: &Person, role: Role) -> Value {
    json!({
        "kind": "drive#permission",
        "id": person.permission_id,
        "type": "user",
        "role": role.name(),
        "emailAddress": person.email,
    })
}

impl Drive {
    /// The user's permission ID, as about.get gives it.
    pub fn permission_id(&self, user: &User) -> Result<String> {
        self.with_tx(|tx| Ok(person(tx, user.id)?.permission_id))
    }

    /// The item's permissions in effect: its owner's, and each other user's
    /// highest, given on it or above (the permissions list of a My Drive
    /// file shows those it inherits).
    pub fn permissions(&self, user: &User, id: &str) -> Result<Vec<Value>> {
        self.with_tx(|tx| {
            let item = Self::visible(tx, user, id)?;
            let mut found = Vec::new();
            for someone in audience(tx, &item)? {
                let person = person(tx, someone)?;
                let viewer = User {
                    id: person.id,
                    email: person.email.clone(),
                    root: String::new(),
                };
                if let Some(role) = role(tx, &viewer, &item)? {
                    found.push(render(&person, role));
                }
            }
            Ok(found)
        })
    }

    pub fn permission(&self, user: &User, id: &str, permission: &str) -> Result<Value> {
        self.permissions(user, id)?
            .into_iter()
            .find(|found| found["id"] == permission)
            .ok_or_else(|| DriveError::new(404, "notFound", format!("Permission not found: {permission}.")))
    }

    /// permissions.create and permissions.update: gives the user `email`
    /// `role` on the item (a permission already there takes the new role).
    /// Its owner or a writer may.
    pub fn share(&self, user: &User, id: &str, body: &Value) -> Result<Value> {
        let kind = body.get("type").and_then(Value::as_str).unwrap_or_default();
        if kind != "user" {
            return Err(DriveError::new(
                501,
                "notImplemented",
                format!("Sharing with type {kind:?} is not served here; type user is."),
            ));
        }
        let role_name = body.get("role").and_then(Value::as_str).unwrap_or_default();
        let role = match role_name {
            "owner" => {
                return Err(DriveError::new(501, "notImplemented", "Ownership transfer is not served here."));
            }
            other => Role::granted(other).ok_or_else(|| DriveError::bad(format!("Invalid value for role: {other:?}.")))?,
        };
        let email = body
            .get("emailAddress")
            .and_then(Value::as_str)
            .ok_or_else(|| DriveError::bad("emailAddress is required for type user."))?;
        self.with_tx(|tx| {
            let item = Self::visible(tx, user, id)?;
            if role_of(tx, user, &item)? < Role::Writer {
                return Err(insufficient());
            }
            let someone: i64 = tx
                .query_row("SELECT id FROM users WHERE email = ?1", [email], |row| row.get(0))
                .optional()?
                .ok_or_else(|| {
                    DriveError::new(400, "invalidSharingRequest", format!("No account on this server has the address {email}."))
                })?;
            if someone == item.owner {
                return Err(DriveError::new(400, "invalidSharingRequest", format!("{email} owns this item.")));
            }
            let before = audience(tx, &item)?;
            tx.execute(
                "INSERT INTO permissions (item, user, role, created_ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(item, user) DO UPDATE SET role = excluded.role",
                params![item.id, someone, role.name(), now_ms()],
            )?;
            // Everything inside comes into view for the new reader, and the
            // item reads as shared for everyone.
            for inside in subtree(tx, &item.id)? {
                tell(tx, &BTreeSet::from([someone]), &inside)?;
            }
            tell(tx, &before, &item.id)?;
            Ok(render(&person(tx, someone)?, role))
        })
    }

    /// permissions.delete: takes back what a permission on this item gave.
    /// A permission a folder above gives is taken back there.
    pub fn unshare(&self, user: &User, id: &str, permission: &str) -> Result<()> {
        self.with_tx(|tx| {
            let item = Self::visible(tx, user, id)?;
            if role_of(tx, user, &item)? < Role::Writer {
                return Err(insufficient());
            }
            let someone: Option<i64> = tx
                .query_row("SELECT id FROM users WHERE permission_id = ?1", [permission], |row| row.get(0))
                .optional()?;
            let someone = someone.ok_or_else(|| DriveError::new(404, "notFound", format!("Permission not found: {permission}.")))?;
            if someone == item.owner {
                return Err(DriveError::new(403, "cannotRemoveOwner", "The owner's permission cannot be removed."));
            }
            let before = audience(tx, &item)?;
            let removed = tx.execute("DELETE FROM permissions WHERE item = ?1 AND user = ?2", params![item.id, someone])?;
            if removed == 0 {
                return Err(DriveError::new(
                    403,
                    "cannotDeleteInheritedPermission",
                    "This permission comes from a folder above; remove it there.",
                ));
            }
            // What the user saw through this permission is gone for them
            // unless another one still shows it; the feed says which.
            for inside in subtree(tx, &item.id)? {
                tell(tx, &BTreeSet::from([someone]), &inside)?;
            }
            tell(tx, &before, &item.id)?;
            Ok(())
        })
    }
}

/// A role that must exist: `visible` found the item.
fn role_of(tx: &Transaction, user: &User, item: &Item) -> Result<Role> {
    role(tx, user, item)?.ok_or_else(|| DriveError::not_found(&item.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drive::{FOLDER_MIME, Upload};

    fn people() -> (tempfile::TempDir, Drive, User, User, User) {
        let dir = tempfile::tempdir().unwrap();
        let drive = Drive::open(dir.path(), "http://127.0.0.1:1").unwrap();
        let user = |email: &str| {
            let token = drive.add_user(email).unwrap();
            drive.user_for_token(&token).unwrap().unwrap()
        };
        let (ann, ben, cat) = (user("ann@example.org"), user("ben@example.org"), user("cat@example.org"));
        (dir, drive, ann, ben, cat)
    }

    fn folder(drive: &Drive, user: &User, name: &str, parent: Option<&str>) -> Item {
        let mut metadata = json!({ "name": name, "mimeType": FOLDER_MIME });
        if let Some(parent) = parent {
            metadata["parents"] = json!([parent]);
        }
        drive.create(user, &metadata, None).unwrap()
    }

    fn file(drive: &Drive, user: &User, name: &str, parent: &str) -> Item {
        let upload = Upload {
            blob: drive.store_bytes(name.as_bytes()).unwrap(),
            mime: "text/plain".into(),
        };
        drive.create(user, &json!({ "name": name, "parents": [parent] }), Some(upload)).unwrap()
    }

    fn share(drive: &Drive, user: &User, item: &str, email: &str, role: &str) {
        drive.share(user, item, &json!({ "type": "user", "role": role, "emailAddress": email })).unwrap();
    }

    fn listed(drive: &Drive, user: &User) -> Vec<String> {
        let mut names: Vec<String> = drive.list(user, None, 1000, None).unwrap().0.into_iter().map(|item| item.name).collect();
        names.sort();
        names
    }

    #[test]
    fn a_shared_folder_shows_with_everything_inside_and_its_role() {
        let (_dir, drive, ann, ben, cat) = people();
        let projects = folder(&drive, &ann, "Projects", None);
        let inner = folder(&drive, &ann, "2026", Some(&projects.id));
        let plan = file(&drive, &ann, "plan.txt", &inner.id);
        file(&drive, &ann, "private.txt", &ann.root);
        assert!(listed(&drive, &ben).is_empty());
        share(&drive, &ann, &projects.id, "ben@example.org", "writer");
        assert_eq!(listed(&drive, &ben), ["2026", "Projects", "plan.txt"]);
        let seen = drive.get(&ben, &plan.id).unwrap();
        let rendered = drive.render(&ben, &seen).unwrap();
        assert_eq!(rendered["capabilities"]["canEdit"], true);
        assert_eq!(rendered["capabilities"]["canTrash"], false, "only the owner trashes in My Drive");
        assert_eq!(rendered["shared"], true);
        assert_eq!(rendered["ownedByMe"], false);
        assert!(rendered.get("sharedWithMeTime").is_none(), "reached through the folder");
        let top = drive.render(&ben, &drive.get(&ben, &projects.id).unwrap()).unwrap();
        assert!(top["sharedWithMeTime"].is_string(), "shared itself");
        assert_eq!(top["parents"], json!([ann.root]), "its real parent, which Ben cannot see");
        assert_eq!(drive.get(&cat, &plan.id).unwrap_err().status, 404);
        share(&drive, &ann, &inner.id, "cat@example.org", "reader");
        let read = drive.render(&cat, &drive.get(&cat, &plan.id).unwrap()).unwrap();
        assert_eq!(read["capabilities"]["canEdit"], false);
        assert_eq!(listed(&drive, &cat), ["2026", "plan.txt"]);
    }

    #[test]
    fn roles_decide_what_each_may_do() {
        let (_dir, drive, ann, ben, cat) = people();
        let projects = folder(&drive, &ann, "Projects", None);
        let plan = file(&drive, &ann, "plan.txt", &projects.id);
        share(&drive, &ann, &projects.id, "ben@example.org", "writer");
        share(&drive, &ann, &projects.id, "cat@example.org", "reader");
        drive.update(&ben, &plan.id, &json!({ "name": "plan v2.txt" }), None, None, None).unwrap();
        let refused = |result: Result<Item>| result.unwrap_err().reason;
        assert_eq!(refused(drive.update(&cat, &plan.id, &json!({ "name": "x" }), None, None, None)), "insufficientFilePermissions");
        assert_eq!(refused(drive.update(&ben, &plan.id, &json!({ "trashed": true }), None, None, None)), "insufficientFilePermissions");
        assert_eq!(
            refused(drive.update(&ben, &plan.id, &json!({}), Some(&ben.root), Some(&projects.id), None)),
            "insufficientFilePermissions",
            "only the owner moves it"
        );
        // A writer adds; the folder's owner can then edit what Ben made.
        let notes = file(&drive, &ben, "notes.txt", &projects.id);
        assert_eq!(notes.owner, ben.id);
        drive.update(&ann, &notes.id, &json!({ "name": "notes 2.txt" }), None, None, None).unwrap();
        assert_eq!(drive.create(&cat, &json!({ "name": "c", "parents": [projects.id] }), None).unwrap_err().reason, "insufficientFilePermissions");
        // A reader cannot share; a writer can.
        let by_reader = drive.share(&cat, &projects.id, &json!({ "type": "user", "role": "reader", "emailAddress": "ben@example.org" }));
        assert_eq!(by_reader.unwrap_err().reason, "insufficientFilePermissions");
        assert_eq!(drive.share(&ann, &projects.id, &json!({ "type": "anyone", "role": "reader" })).unwrap_err().status, 501);
        assert_eq!(
            drive.share(&ann, &projects.id, &json!({ "type": "user", "role": "owner", "emailAddress": "ben@example.org" })).unwrap_err().status,
            501
        );
    }

    #[test]
    fn changes_reach_everyone_who_sees_them_and_losing_access_reads_as_removed() {
        let (_dir, drive, ann, ben, _cat) = people();
        let projects = folder(&drive, &ann, "Projects", None);
        let plan = file(&drive, &ann, "plan.txt", &projects.id);
        let start = drive.start_token().unwrap();
        share(&drive, &ann, &projects.id, "ben@example.org", "writer");
        let page = drive.changes(&ben, &start, 100).unwrap();
        let ids: BTreeSet<String> = page.changes.iter().filter(|(_, item)| item.is_some()).map(|(id, _)| id.clone()).collect();
        assert_eq!(ids, BTreeSet::from([projects.id.clone(), plan.id.clone()]), "the folder and what is inside come into view");
        let from = page.new_start.unwrap();
        drive.update(&ann, &plan.id, &json!({ "name": "plan v2.txt" }), None, None, None).unwrap();
        let edit = drive.changes(&ben, &from, 100).unwrap();
        assert_eq!(edit.changes.len(), 1);
        assert_eq!(edit.changes[0].1.as_ref().unwrap().name, "plan v2.txt", "Ann's edit reaches Ben");
        let from = edit.new_start.unwrap();
        let ben_permission = drive.permission_id(&ben).unwrap();
        drive.unshare(&ann, &projects.id, &ben_permission).unwrap();
        let gone = drive.changes(&ben, &from, 100).unwrap();
        assert!(gone.changes.iter().all(|(_, item)| item.is_none()), "removed, not shown");
        assert_eq!(gone.changes.len(), 2);
        assert!(listed(&drive, &ben).is_empty());
        let permissions = drive.permissions(&ann, &projects.id).unwrap();
        assert_eq!(permissions.len(), 1, "the owner's alone");
        assert_eq!(permissions[0]["role"], "owner");
    }
}
