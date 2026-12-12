//! files.list's search query `q`, as the Drive API v3 guides "Search query
//! terms and operators" (`ref-search-terms`) and "Search for files and
//! folders" (`search-files`) give it: clauses `query_term operator values`
//! joined by `and`, `or` and `not`, grouped by parentheses; string values in
//! single quotes, with `\'` and `\\` as the escapes; dates in RFC 3339,
//! "default time zone is UTC".
//!
//! Served: `mimeType` (`=`, `!=`, `contains`), `trashed` (`=`, `!=`),
//! `'ID' in parents` (with `root`, as files.get takes it), `'EMAIL' in
//! owners`, `sharedWithMe`, `shortcutDetails.targetId =`, and `modifiedTime`
//! and `createdTime` compared with a date. Where the guides leave a rule
//! open, the answer is 501 `notImplemented` naming the term, never a guess:
//! `name` (the guide: "The `contains` operator only performs prefix
//! matching for a `name` term", without saying whether of the name or of
//! each word, or with what case rules), `fullText`, `starred`,
//! `viewedByMeTime`, `properties` and `appProperties` (`has`),
//! `visibility`, `writers`, `readers` and `labels`; and `and` beside `or`
//! without parentheses, since the guides give no precedence.

use crate::drive::{DriveError, Item, Result, User};
use crate::time;

#[derive(Clone, Debug, PartialEq)]
pub enum Query {
    All(Vec<Query>),
    Any(Vec<Query>),
    Not(Box<Query>),
    Mime(Text, String),
    Trashed(bool),
    InParents(String),
    InOwners(String),
    SharedWithMe(bool),
    ShortcutTarget(String),
    Time(Field, Order, i64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Text {
    Is,
    IsNot,
    Contains,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Modified,
    Created,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Less,
    LessOrEqual,
    Equal,
    NotEqual,
    Greater,
    GreaterOrEqual,
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Text(String),
    Op(&'static str),
    Open,
    Close,
    Brace,
}

fn invalid(detail: impl std::fmt::Display) -> DriveError {
    DriveError::new(400, "invalid", format!("Invalid query: {detail}"))
}

fn not_served(term: &str) -> DriveError {
    DriveError::new(
        501,
        "notImplemented",
        format!("The query term {term} is not served here: the Drive guides leave its rules open."),
    )
}

fn lex(q: &str) -> Result<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut chars = q.chars().peekable();
    while let Some(&c) = chars.peek() {
        chars.next();
        let token = match c {
            c if c.is_whitespace() => continue,
            '(' => Token::Open,
            ')' => Token::Close,
            '{' | '}' => Token::Brace,
            '\'' => {
                let mut text = String::new();
                loop {
                    match chars.next() {
                        None => return Err(invalid("a string is not closed")),
                        Some('\'') => break,
                        Some('\\') => match chars.next() {
                            Some(escaped @ ('\'' | '\\')) => text.push(escaped),
                            _ => return Err(invalid("a backslash in a string escapes only ' and \\")),
                        },
                        Some(other) => text.push(other),
                    }
                }
                Token::Text(text)
            }
            '=' => Token::Op("="),
            '!' if chars.next_if_eq(&'=').is_some() => Token::Op("!="),
            '<' if chars.next_if_eq(&'=').is_some() => Token::Op("<="),
            '<' => Token::Op("<"),
            '>' if chars.next_if_eq(&'=').is_some() => Token::Op(">="),
            '>' => Token::Op(">"),
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(next) = chars.next_if(|next| next.is_ascii_alphanumeric() || matches!(next, '_' | '.' | '/')) {
                    word.push(next);
                }
                Token::Word(word)
            }
            other => return Err(invalid(format!("unexpected {other:?}"))),
        };
        tokens.push(token);
    }
    Ok(tokens)
}

/// Reads a `q`; an empty one is no filter, and is not passed here.
pub fn parse(q: &str) -> Result<Query> {
    let mut parser = Parser { tokens: lex(q)?, at: 0 };
    let query = parser.expression()?;
    if parser.at < parser.tokens.len() {
        return Err(invalid("text after a complete query"));
    }
    Ok(query)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.at).cloned();
        self.at += 1;
        token
    }

    /// The guides write keywords in lowercase; another case is read alike.
    fn keyword(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Token::Word(found)) if found.eq_ignore_ascii_case(word))
    }

    fn expression(&mut self) -> Result<Query> {
        let mut operands = vec![self.unary()?];
        let mut joined_by: Option<&str> = None;
        loop {
            let this = if self.keyword("and") {
                "and"
            } else if self.keyword("or") {
                "or"
            } else {
                break;
            };
            if joined_by.is_some_and(|before| before != this) {
                return Err(DriveError::new(
                    501,
                    "notImplemented",
                    "A query with and beside or needs parentheses here: the Drive guides give no precedence.",
                ));
            }
            joined_by = Some(this);
            self.at += 1;
            operands.push(self.unary()?);
        }
        if operands.len() == 1 {
            return Ok(operands.remove(0));
        }
        Ok(if joined_by == Some("or") { Query::Any(operands) } else { Query::All(operands) })
    }

    fn unary(&mut self) -> Result<Query> {
        if self.keyword("not") {
            self.at += 1;
            return Ok(Query::Not(Box::new(self.unary()?)));
        }
        if self.peek() == Some(&Token::Open) {
            self.at += 1;
            let inner = self.expression()?;
            if self.next() != Some(Token::Close) {
                return Err(invalid("a parenthesis is not closed"));
            }
            return Ok(inner);
        }
        self.clause()
    }

    fn clause(&mut self) -> Result<Query> {
        match self.next() {
            Some(Token::Text(value)) => {
                if !self.keyword("in") {
                    return Err(invalid("a string starts a clause only before in"));
                }
                self.at += 1;
                match self.next() {
                    Some(Token::Word(collection)) => match collection.as_str() {
                        "parents" => Ok(Query::InParents(value)),
                        "owners" => Ok(Query::InOwners(value)),
                        "writers" | "readers" | "labels" => Err(not_served(&collection)),
                        other => Err(invalid(format!("{other} is not a collection a query searches"))),
                    },
                    _ => Err(invalid("in needs a collection")),
                }
            }
            Some(Token::Word(term)) => self.term(&term),
            _ => Err(invalid("a clause is missing")),
        }
    }

    fn term(&mut self, term: &str) -> Result<Query> {
        match term {
            // Bare, as in the guide's `sharedWithMe and name contains 'hello'`,
            // or compared with a boolean.
            "sharedWithMe" => match self.peek() {
                Some(Token::Op("=" | "!=")) => {
                    let equal = self.equality(term)?;
                    Ok(Query::SharedWithMe(self.boolean()? == equal))
                }
                _ => Ok(Query::SharedWithMe(true)),
            },
            "trashed" => {
                let equal = self.equality(term)?;
                Ok(Query::Trashed(self.boolean()? == equal))
            }
            "mimeType" => {
                let text = match self.next() {
                    Some(Token::Op("=")) => Text::Is,
                    Some(Token::Op("!=")) => Text::IsNot,
                    Some(Token::Word(word)) if word.eq_ignore_ascii_case("contains") => Text::Contains,
                    _ => return Err(invalid("mimeType takes =, != or contains")),
                };
                Ok(Query::Mime(text, self.string()?))
            }
            "shortcutDetails.targetId" => match self.next() {
                Some(Token::Op("=")) => Ok(Query::ShortcutTarget(self.string()?)),
                Some(Token::Op("!=")) => Err(not_served("shortcutDetails.targetId with !=")),
                _ => Err(invalid("shortcutDetails.targetId takes = or !=")),
            },
            "modifiedTime" | "createdTime" => {
                let field = if term == "modifiedTime" { Field::Modified } else { Field::Created };
                let order = match self.next() {
                    Some(Token::Op("<")) => Order::Less,
                    Some(Token::Op("<=")) => Order::LessOrEqual,
                    Some(Token::Op("=")) => Order::Equal,
                    Some(Token::Op("!=")) => Order::NotEqual,
                    Some(Token::Op(">")) => Order::Greater,
                    Some(Token::Op(">=")) => Order::GreaterOrEqual,
                    _ => return Err(invalid(format!("{term} takes <, <=, =, !=, > or >="))),
                };
                let text = self.string()?;
                // "default time zone is UTC": a date without an offset is
                // read with "Z".
                let at = time::parse_ms(&text)
                    .or_else(|| time::parse_ms(&format!("{text}Z")))
                    .ok_or_else(|| invalid(format!("{text:?} is not an RFC 3339 date-time")))?;
                Ok(Query::Time(field, order, at))
            }
            "name" | "fullText" | "starred" | "viewedByMeTime" | "properties" | "appProperties" | "visibility" => {
                Err(not_served(term))
            }
            other if other.starts_with("labels/") => Err(not_served("labels")),
            "parents" | "owners" | "writers" | "readers" => Err(invalid(format!("{term} is searched as 'value' in {term}"))),
            other => Err(invalid(format!("{other} is not a query term"))),
        }
    }

    /// `=` is true, `!=` false.
    fn equality(&mut self, term: &str) -> Result<bool> {
        match self.next() {
            Some(Token::Op("=")) => Ok(true),
            Some(Token::Op("!=")) => Ok(false),
            _ => Err(invalid(format!("{term} takes = or !="))),
        }
    }

    fn boolean(&mut self) -> Result<bool> {
        match self.next() {
            Some(Token::Word(word)) if word == "true" => Ok(true),
            Some(Token::Word(word)) if word == "false" => Ok(false),
            _ => Err(invalid("expected true or false")),
        }
    }

    fn string(&mut self) -> Result<String> {
        match self.next() {
            Some(Token::Text(text)) => Ok(text),
            _ => Err(invalid("expected a string in single quotes")),
        }
    }
}

impl Query {
    /// Whether `item`, as `user` sees it, matches; `owner_email` names an
    /// owner by user ID.
    pub fn matches(&self, item: &Item, user: &User, owner_email: &mut dyn FnMut(i64) -> Result<String>) -> Result<bool> {
        Ok(match self {
            Query::All(parts) => {
                for part in parts {
                    if !part.matches(item, user, owner_email)? {
                        return Ok(false);
                    }
                }
                true
            }
            Query::Any(parts) => {
                for part in parts {
                    if part.matches(item, user, owner_email)? {
                        return Ok(true);
                    }
                }
                false
            }
            Query::Not(inner) => !inner.matches(item, user, owner_email)?,
            Query::Mime(Text::Is, value) => item.mime == *value,
            Query::Mime(Text::IsNot, value) => item.mime != *value,
            Query::Mime(Text::Contains, value) => item.mime.contains(value.as_str()),
            Query::Trashed(value) => item.trashed == *value,
            Query::InParents(id) => {
                let id = if id == "root" { user.root.as_str() } else { id.as_str() };
                item.parent.as_deref() == Some(id)
            }
            // As the users table compares addresses: COLLATE NOCASE, which
            // folds ASCII letters only.
            Query::InOwners(email) => owner_email(item.owner)?.eq_ignore_ascii_case(email),
            // Every item a user lists is their own until sharing (DESIGN.md
            // section 4.8), so none is shared with them.
            Query::SharedWithMe(value) => (item.owner != user.id) == *value,
            Query::ShortcutTarget(id) => item.shortcut_target.as_deref() == Some(id.as_str()),
            Query::Time(field, order, at) => {
                let value = match field {
                    Field::Modified => item.modified_ms,
                    Field::Created => item.created_ms,
                };
                match order {
                    Order::Less => value < *at,
                    Order::LessOrEqual => value <= *at,
                    Order::Equal => value == *at,
                    Order::NotEqual => value != *at,
                    Order::Greater => value > *at,
                    Order::GreaterOrEqual => value >= *at,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOLDER: &str = "application/vnd.google-apps.folder";

    fn item(name: &str, mime: &str, parent: &str, trashed: bool, modified: &str) -> Item {
        let modified_ms = time::parse_ms(modified).unwrap();
        Item {
            id: format!("id-{name}"),
            owner: 1,
            name: name.into(),
            mime: mime.into(),
            parent: Some(parent.into()),
            trashed,
            explicitly_trashed: trashed,
            version: 1,
            modified_ms,
            created_ms: modified_ms,
            shortcut_target: None,
            properties: Default::default(),
            head: None,
        }
    }

    fn user() -> User {
        User {
            id: 1,
            email: "ann@example.org".into(),
            root: "ROOT".into(),
        }
    }

    fn matching(q: &str, items: &[Item]) -> Vec<String> {
        let query = parse(q).unwrap();
        let mut owner = |id: i64| -> Result<String> {
            assert_eq!(id, 1);
            Ok("ann@example.org".to_owned())
        };
        items
            .iter()
            .filter(|item| query.matches(item, &user(), &mut owner).unwrap())
            .map(|item| item.name.clone())
            .collect()
    }

    fn items() -> Vec<Item> {
        vec![
            item("Docs", FOLDER, "ROOT", false, "2026-01-01T00:00:00Z"),
            item("Old", FOLDER, "ROOT", true, "2026-01-01T00:00:00Z"),
            item("a.jpg", "image/jpeg", "id-Docs", false, "2026-03-01T12:00:00Z"),
            item("b.mp4", "video/mp4", "id-Docs", false, "2026-02-01T00:00:00Z"),
            item("c.txt", "text/plain", "ROOT", false, "2026-02-01T00:00:00Z"),
        ]
    }

    #[test]
    fn the_queries_drivesync_sends_are_answered() {
        let items = items();
        assert_eq!(matching(&format!("mimeType = '{FOLDER}' and trashed = false"), &items), ["Docs"]);
        assert_eq!(matching("'id-Docs' in parents", &items), ["a.jpg", "b.mp4"]);
        assert_eq!(matching("'root' in parents and trashed = false", &items), ["Docs", "c.txt"]);
    }

    #[test]
    fn the_guides_examples_that_are_served_are_read_as_written() {
        let items = items();
        assert_eq!(matching(&format!("mimeType != '{FOLDER}'"), &items), ["a.jpg", "b.mp4", "c.txt"]);
        assert_eq!(matching("trashed = true", &items), ["Old"]);
        assert_eq!(matching("mimeType='image/jpeg'", &items), ["a.jpg"]);
        assert_eq!(
            matching(
                "modifiedTime > '2026-01-15T00:00:00' and (mimeType contains 'image/' or mimeType contains 'video/')",
                &items
            ),
            ["a.jpg", "b.mp4"]
        );
        assert_eq!(
            matching(&format!("mimeType = '{FOLDER}' or mimeType = 'application/vnd.google-apps.shortcut'"), &items),
            ["Docs", "Old"]
        );
        assert_eq!(matching("'ann@example.org' in owners", &items).len(), 5);
        assert_eq!(matching("'Ann@Example.org' in owners", &items).len(), 5, "as the users table compares");
        assert!(matching("'someone@example.org' in owners", &items).is_empty());
        assert!(matching("sharedWithMe", &items).is_empty(), "every item is the user's own");
        assert_eq!(matching("not trashed = true", &items).len(), 4);
        assert_eq!(matching("createdTime < '2026-02-01T00:00:00'", &items), ["Docs", "Old"]);
    }

    #[test]
    fn a_date_without_an_offset_is_utc_and_one_with_an_offset_keeps_it() {
        let utc = parse("modifiedTime > '2012-06-04T12:00:00'").unwrap();
        assert_eq!(utc, parse("modifiedTime > '2012-06-04T12:00:00Z'").unwrap());
        let Query::Time(_, _, pacific) = parse("modifiedTime > '2012-06-04T12:00:00-08:00'").unwrap() else {
            panic!("a time clause");
        };
        let Query::Time(_, _, at) = utc else { panic!("a time clause") };
        assert_eq!(pacific - at, 8 * 3_600_000);
    }

    #[test]
    fn strings_take_the_guides_escapes() {
        // The guide's example: `name contains 'quinn\'s paper\\essay'`, here
        // in a term this server answers.
        assert_eq!(
            parse(r"'quinn\'s paper\\essay' in parents").unwrap(),
            Query::InParents(r"quinn's paper\essay".into())
        );
        assert_eq!(parse(r"'a\b' in parents").unwrap_err().status, 400);
        assert_eq!(parse("'open in parents").unwrap_err().status, 400);
    }

    #[test]
    fn terms_whose_rules_the_guides_leave_open_are_refused_by_name() {
        for q in [
            "name = 'hello'",
            "name contains 'Hello'",
            "fullText contains 'hello'",
            "starred = true",
            "viewedByMeTime > '2026-01-01T00:00:00'",
            "properties has { key='mass' and value='1.3kg' }",
            "visibility = 'limited'",
            "'test@example.org' in writers",
            "'test@example.org' in readers",
            "'labels/L1' in labels",
            "labels/L1.F1 = 'v'",
            "trashed = false and mimeType = 'a' or trashed = true",
        ] {
            let error = parse(q).unwrap_err();
            assert_eq!((error.status, error.reason), (501, "notImplemented"), "{q}");
        }
    }

    #[test]
    fn malformed_queries_are_invalid() {
        for q in [
            "colour = 'red'",
            "trashed = 'false'",
            "trashed contains 'x'",
            "parents = 'x'",
            "'x' in children",
            "mimeType =",
            "(trashed = true",
            "trashed = true)",
            "modifiedTime > 'yesterday'",
            "trashed = true trashed = false",
            "",
        ] {
            let error = parse(q).unwrap_err();
            assert_eq!((error.status, error.reason), (400, "invalid"), "{q}");
        }
    }
}
