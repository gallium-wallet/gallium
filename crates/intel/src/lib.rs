//! Lists of known addresses, each a SQLite file the user put into a folder:
//! opened for reading only, and asked about one address at a time. Nothing
//! here uses the network or writes a file.
//!
//! The files come from outside and are not trusted: only a plain table is
//! read, a question is given up after [`MAX_STEPS`], and texts are cut and
//! cleaned. The format (`PRAGMA user_version` 1):
//!
//! ```sql
//! CREATE TABLE info (key TEXT PRIMARY KEY, value TEXT NOT NULL);
//! CREATE TABLE addresses (address TEXT PRIMARY KEY, name TEXT NOT NULL,
//!                         note TEXT NOT NULL) WITHOUT ROWID;
//! ```
//!
//! `info` may have `title`, `about`, `source`, `license`, `made`, `color`
//! and `warn` ("1").

use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// The version of the format read here.
pub const VERSION: i64 = 1;
/// Files looked at in the folder.
pub const MAX_LISTS: usize = 64;
const MAX_FILE: u64 = 1 << 30;
/// The longest address asked for (BIP173: 90).
const MAX_ADDRESS: usize = 100;
const MAX_NAME: usize = 80;
const MAX_TEXT: usize = 300;
/// Thousands of SQLite's own steps a question may take: one found by its key
/// takes none of them, one that reads a whole file is stopped.
const MAX_STEPS: u32 = 100;

/// A list, open.
pub struct List {
    /// Its file's name.
    pub file: String,
    pub title: String,
    pub about: String,
    pub source: String,
    pub license: String,
    pub made: String,
    /// The colour and the warning it suggests.
    pub color: String,
    pub warn: bool,
    db: Connection,
    steps: Arc<AtomicU32>,
}

/// What a list says of an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub note: String,
}

/// A file that is not a list that can be used, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bad {
    pub file: String,
    pub why: String,
}

/// The `.db` files of `dir` by name, opened. None when it is not there.
pub fn scan(dir: &Path) -> (Vec<List>, Vec<Bad>) {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.') && n.to_ascii_lowercase().ends_with(".db"))
        .collect();
    names.sort();
    let (mut lists, mut bad) = (Vec::new(), Vec::new());
    for (i, file) in names.into_iter().enumerate() {
        let opened = if i < MAX_LISTS {
            List::open(&dir.join(&file))
        } else {
            Err(format!("Only the first {MAX_LISTS} files are used"))
        };
        match opened {
            Ok(l) => lists.push(l),
            Err(why) => bad.push(Bad {
                file: clean(&file, MAX_NAME),
                why,
            }),
        }
    }
    (lists, bad)
}

impl List {
    pub fn open(path: &Path) -> Result<List, String> {
        let file = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("No file name")?
            .to_string();
        // Not a pipe or a device, which opening could wait for.
        let meta = std::fs::metadata(path).map_err(|e| format!("Cannot be read: {e}"))?;
        if !meta.is_file() {
            return Err("Not a file".into());
        }
        if meta.len() > MAX_FILE {
            return Err("Larger than 1 GB".into());
        }
        let (db, steps) = connect(path).map_err(|e| format!("Cannot be read: {e}"))?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| format!("Not a database that can be read: {e}"))?;
        // A view, or a table made by code, could do anything when read.
        let plain = |name: &str| {
            steps.store(0, Ordering::Relaxed);
            db.query_row(
                "SELECT count(*) FROM sqlite_schema \
                 WHERE type = 'table' AND name = ?1 AND rootpage > 0",
                [name],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n == 1)
            .map_err(|e| format!("Not a database that can be read: {e}"))
        };
        if version != VERSION || !plain("addresses")? || !plain("info")? {
            return Err("Not in the format of Gallium's lists (see INTELLIGENCE.md)".into());
        }
        let info = |key: &str, most: usize| {
            steps.store(0, Ordering::Relaxed);
            db.query_row("SELECT value FROM info WHERE key = ?1", [key], |r| {
                text(r, 0, most)
            })
            .optional()
            .map(Option::unwrap_or_default)
            .map_err(|e| format!("Its description cannot be read: {e}"))
        };
        let title = info("title", MAX_NAME)?;
        let list = List {
            title: if title.is_empty() {
                clean(file.get(..file.len() - 3).unwrap_or(&file), MAX_NAME)
            } else {
                title
            },
            about: info("about", MAX_TEXT)?,
            source: info("source", MAX_TEXT)?,
            license: info("license", MAX_NAME)?,
            made: info("made", 20)?,
            color: info("color", 20)?,
            warn: info("warn", 20)? == "1",
            file,
            db,
            steps,
        };
        // Its columns are there, and looking one up does not read it all.
        list.find("-")?;
        Ok(list)
    }

    /// What it says of `address` (bech32 in lower case), if it is on it.
    pub fn find(&self, address: &str) -> Result<Option<Entry>, String> {
        if address.is_empty() || address.len() > MAX_ADDRESS {
            return Ok(None);
        }
        self.steps.store(0, Ordering::Relaxed);
        self.db
            .prepare("SELECT name, note FROM addresses WHERE address = ?1 LIMIT 1")
            .and_then(|mut q| {
                q.query_row([address], |r| {
                    Ok(Entry {
                        name: text(r, 0, MAX_NAME)?,
                        note: text(r, 1, MAX_TEXT)?,
                    })
                })
                .optional()
            })
            .map_err(|e| format!("Cannot be searched: {e}"))
    }

    /// How many addresses it has.
    pub fn count(&self) -> Result<u64, String> {
        self.steps.store(0, Ordering::Relaxed);
        self.db
            .query_row("SELECT count(*) FROM addresses", [], |r| r.get::<_, i64>(0))
            .map(|n| n.max(0) as u64)
            .map_err(|e| format!("Cannot be counted: {e}"))
    }
}

/// `path` opened so that SQLite neither writes nor locks nor looks for
/// files beside it, and runs nothing the file brings.
fn connect(path: &Path) -> rusqlite::Result<(Connection, Arc<AtomicU32>)> {
    let mut db = Connection::open_with_flags(
        uri(path),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1 << 20)?;
    db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    db.set_limit(Limit::SQLITE_LIMIT_WORKER_THREADS, 0)?;
    let steps = Arc::new(AtomicU32::new(0));
    let n = steps.clone();
    db.progress_handler(
        1000,
        Some(move || n.fetch_add(1, Ordering::Relaxed) >= MAX_STEPS),
    )?;
    db.execute_batch(
        "PRAGMA cell_size_check = ON; PRAGMA mmap_size = 0; PRAGMA temp_store = MEMORY;",
    )?;
    Ok((db, steps))
}

/// As SQLite's `file:` address; `immutable`: no locks, no journal.
fn uri(path: &Path) -> String {
    let path = path.to_string_lossy().replace('\\', "/");
    let mut s = String::from("file:");
    // A drive letter needs a slash before it.
    if !path.starts_with('/') && path.as_bytes().get(1) == Some(&b':') {
        s.push('/');
    }
    for c in path.chars() {
        match c {
            '%' => s += "%25",
            '?' => s += "%3f",
            '#' => s += "%23",
            c => s.push(c),
        }
    }
    s + "?immutable=1"
}

/// Column `i` as text; anything else in it is nothing.
fn text(r: &Row, i: usize, most: usize) -> rusqlite::Result<String> {
    Ok(match r.get_ref(i)? {
        ValueRef::Text(t) => clean(&String::from_utf8_lossy(t), most),
        _ => String::new(),
    })
}

/// On one line, at most `most` letters, without those that are not seen or
/// turn the text around.
fn clean(s: &str, most: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
    };
    // Cut first: a file's text can be long.
    let words: String = s
        .chars()
        .take(most * 4)
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !hidden(*c))
        .collect();
    let line = words.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= most {
        return line;
    }
    line.chars().take(most - 1).chain(['…']).collect()
}

/// Makes a list at `path`: (key, value) for `info`, and (address, name, note).
#[cfg(any(test, feature = "make"))]
pub fn make(path: &Path, info: &[(&str, &str)], rows: &[(&str, &str, &str)]) -> Result<(), String> {
    let all = || {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA user_version = 1;
             CREATE TABLE info (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE addresses (address TEXT PRIMARY KEY, name TEXT NOT NULL, note TEXT NOT NULL) WITHOUT ROWID;",
        )?;
        for (k, v) in info {
            db.execute("INSERT INTO info VALUES (?1, ?2)", [k, v])?;
        }
        for (a, n, t) in rows {
            db.execute("INSERT INTO addresses VALUES (?1, ?2, ?3)", [a, n, t])?;
        }
        Ok(())
    };
    all().map_err(|e: rusqlite::Error| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const A: &str = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2";
    const TABLES: &str = "PRAGMA user_version = 1;
        CREATE TABLE info (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE addresses (address TEXT PRIMARY KEY, name TEXT NOT NULL, note TEXT NOT NULL) WITHOUT ROWID;";

    /// A folder of its own for the test `name`, empty.
    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gallium-intel-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn run(path: &Path, sql: &str) {
        Connection::open(path).unwrap().execute_batch(sql).unwrap();
    }

    #[test]
    fn a_list_is_read() {
        let d = dir("read %20 ?#");
        run(
            &d.join("mine.db"),
            &format!(
                "{TABLES} INSERT INTO info VALUES ('title','My list'),('color','red'),('warn','1');
                 INSERT INTO addresses VALUES ('{A}','Some Exchange','seen in 2020');"
            ),
        );
        run(&d.join("bare.DB"), TABLES);
        std::fs::write(d.join("readme.txt"), "x").unwrap();
        let (lists, bad) = scan(&d);
        assert_eq!(bad, []);
        assert_eq!(lists.len(), 2);
        assert_eq!(lists[0].title, "bare");
        let l = &lists[1];
        assert_eq!(
            (l.title.as_str(), l.color.as_str(), l.warn),
            ("My list", "red", true)
        );
        assert_eq!(l.count(), Ok(1));
        let e = l.find(A).unwrap().unwrap();
        assert_eq!(
            (e.name.as_str(), e.note.as_str()),
            ("Some Exchange", "seen in 2020")
        );
        assert_eq!(l.find("bc1q"), Ok(None));
        assert_eq!(l.find(&"1".repeat(5000)), Ok(None));
        // Nothing was written beside them.
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 3);
        assert!(l.db.execute_batch("DELETE FROM addresses").is_err());
        assert!(scan(&d.join("none")).0.is_empty());
    }

    #[test]
    fn other_files_are_refused() {
        let d = dir("refused");
        std::fs::write(d.join("a.db"), "not a database, but long enough to look at").unwrap();
        std::fs::write(d.join("b.db"), "").unwrap();
        std::fs::create_dir(d.join("c.db")).unwrap();
        run(&d.join("d.db"), &TABLES.replace("= 1", "= 2"));
        // What only looks like the table.
        run(
            &d.join("e.db"),
            "PRAGMA user_version = 1; CREATE TABLE info (key, value);
             CREATE VIEW addresses AS SELECT 'a' AS address, 'b' AS name, 'c' AS note;",
        );
        run(
            &d.join("f.db"),
            "PRAGMA user_version = 1; CREATE TABLE info (key, value); CREATE TABLE addresses (address);",
        );
        let (lists, bad) = scan(&d);
        assert!(lists.is_empty());
        assert_eq!(bad.len(), 6, "{bad:?}");
    }

    #[test]
    fn a_list_without_an_index_is_not_read_through() {
        let d = dir("slow");
        run(
            &d.join("slow.db"),
            "PRAGMA user_version = 1; CREATE TABLE info (key, value);
             CREATE TABLE addresses (address, name, note);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200000)
             INSERT INTO addresses SELECT 'x' || i, '', '' FROM n;",
        );
        let (lists, bad) = scan(&d);
        assert!(
            lists.is_empty() && bad[0].why.contains("interrupted"),
            "{bad:?}"
        );
    }

    #[test]
    fn damage_is_an_error() {
        let d = dir("damage");
        let p = d.join("x.db");
        let rows: String = (0..3000)
            .map(|i| format!("INSERT INTO addresses VALUES ('{A}{i:05}','n','t');"))
            .collect();
        run(&p, &format!("{TABLES} BEGIN; {rows} COMMIT;"));
        let whole = std::fs::read(&p).unwrap();
        for at in (100..whole.len()).step_by(611) {
            let mut b = whole.clone();
            for x in b.iter_mut().skip(at).take(200) {
                *x ^= 0xa5;
            }
            std::fs::write(&p, &b).unwrap();
            if let Ok(l) = List::open(&p) {
                for i in (0..3000).step_by(500) {
                    let _ = l.find(&format!("{A}{i:05}"));
                }
                let _ = l.count();
            }
            std::fs::write(&p, &whole[..at]).unwrap();
            let _ = List::open(&p).map(|l| l.find(A));
        }
    }

    #[test]
    fn texts_are_cleaned() {
        assert_eq!(clean(" a\n\tb\u{202e}c\u{0} ", 10), "a bc");
        assert_eq!(clean("aaaaaaaaaaaa", 5), "aaaa…");
        assert_eq!(clean(&"é".repeat(5000), 80).chars().count(), 80);
    }

    #[test]
    fn addresses_of_files() {
        assert_eq!(
            uri(Path::new("/a b/50%?#.db")),
            "file:/a b/50%25%3f%23.db?immutable=1"
        );
        assert_eq!(uri(Path::new("C:\\x\\y.db")), "file:/C:/x/y.db?immutable=1");
    }
}
