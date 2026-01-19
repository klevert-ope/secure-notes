//! Database layer with encryption at rest.
//! Uses XChaCha20-Poly1305 for encryption and Argon2id for key derivation.

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use rusqlite::{Connection, Result as SqlResult, params};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const VERIFIER_PLAINTEXT: &[u8] = b"secure-notes-v1";

/// Preferred database path in the user's local data directory.
pub fn db_path() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("secure-notes")
        .join("app.db")
}

pub fn open_db<P: AsRef<Path>>(path: P) -> SqlResult<Connection> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    }
    let conn = Connection::open(path)?;
    // Use Write-Ahead Logging for improved concurrency and reliability.
    conn.pragma_update(None, "journal_mode", "WAL")?;
    ensure_schema(&conn)?;
    Ok(conn)
}

fn ensure_schema(conn: &Connection) -> SqlResult<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt BLOB NOT NULL,
            key_verifier BLOB NOT NULL
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title_enc BLOB NOT NULL,
            content_enc BLOB NOT NULL,
            created_at INTEGER NOT NULL
        )",
        [],
    )?;
    Ok(())
}

pub fn vault_needs_creation(conn: &Connection) -> SqlResult<bool> {
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))?;
    Ok(count == 0)
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, argon2::Error> {
    let mut key = [0u8; KEY_LEN];
    Argon2::default().hash_password_into(password.as_bytes(), salt, &mut key)?;
    Ok(Zeroizing::new(key))
}

fn derive_key_from_db(conn: &Connection, password: &str) -> SqlResult<Zeroizing<[u8; KEY_LEN]>> {
    let salt: Vec<u8> = conn.query_row("SELECT salt FROM meta WHERE id = 1", [], |r| r.get(0))?;
    derive_key(password, &salt).map_err(|e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("{:?}", e),
        )))
    })
}

fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("key length");
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).expect("getrandom");
    let nonce_arr = chacha20poly1305::aead::generic_array::GenericArray::from_slice(&nonce);
    let ciphertext = cipher.encrypt(nonce_arr, plaintext).expect("encrypt");
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

fn decrypt(key: &[u8; KEY_LEN], blob: &[u8]) -> Result<String, &'static str> {
    if blob.len() < NONCE_LEN + 16 {
        return Err("ciphertext too short");
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| "key")?;
    let (nonce_slice, ct) = blob.split_at(NONCE_LEN);
    let nonce_arr = chacha20poly1305::aead::generic_array::GenericArray::from_slice(nonce_slice);
    let plain = cipher.decrypt(nonce_arr, ct).map_err(|_| "decrypt")?;
    String::from_utf8(plain).map_err(|_| "utf8")
}

#[derive(Debug)]
pub enum UnlockError {
    WrongPassword,
    Db(#[allow(dead_code)] rusqlite::Error),
}

impl From<rusqlite::Error> for UnlockError {
    fn from(e: rusqlite::Error) -> Self {
        UnlockError::Db(e)
    }
}

pub fn init_vault(conn: &Connection, password: &str) -> SqlResult<Zeroizing<[u8; KEY_LEN]>> {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("{:?}", e),
        )))
    })?;
    let key = derive_key(password, &salt).map_err(|e| {
        rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
            std::io::ErrorKind::Other,
            format!("{:?}", e),
        )))
    })?;
    let verifier = encrypt(&*key, VERIFIER_PLAINTEXT);
    conn.execute(
        "INSERT OR REPLACE INTO meta (id, salt, key_verifier) VALUES (1, ?1, ?2)",
        params![&salt as &[u8], verifier.as_slice()],
    )?;
    Ok(key)
}

pub fn try_unlock(conn: &Connection, password: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, UnlockError> {
    let key = derive_key_from_db(conn, password)?;
    let verifier_blob: Vec<u8> = conn.query_row("SELECT key_verifier FROM meta WHERE id = 1", [], |r| r.get(0))?;
    match decrypt(&*key, &verifier_blob) {
        Ok(s) if s.as_bytes() == VERIFIER_PLAINTEXT => Ok(key),
        _ => Err(UnlockError::WrongPassword),
    }
}

#[derive(Debug, Clone)]
pub struct Note {
    pub id: i64,
    pub title: String,
    pub content: String,
    #[allow(dead_code)]
    pub created_at: i64,
}

pub fn insert_note(conn: &Connection, key: &[u8; KEY_LEN], title: &str, content: &str) -> SqlResult<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    insert_note_with_created(conn, key, title, content, now)
}

fn insert_note_with_created(
    conn: &Connection,
    key: &[u8; KEY_LEN],
    title: &str,
    content: &str,
    created_at: i64,
) -> SqlResult<i64> {
    let tenc = encrypt(key, title.as_bytes());
    let cenc = encrypt(key, content.as_bytes());
    conn.execute(
        "INSERT INTO notes (title_enc, content_enc, created_at) VALUES (?1, ?2, ?3)",
        params![tenc.as_slice(), cenc.as_slice(), created_at],
    )?;
    // Ensure data is flushed to the main database file from the WAL.
    let _ = conn.execute("PRAGMA wal_checkpoint(FULL)", []);
    Ok(conn.last_insert_rowid())
}

pub fn list_notes(conn: &Connection, key: &[u8; KEY_LEN]) -> SqlResult<Vec<Note>> {
    let mut stmt = conn.prepare(
        "SELECT id, title_enc, content_enc, created_at FROM notes ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], |row| {
        let id: i64 = row.get(0)?;
        let tenc: Vec<u8> = row.get(1)?;
        let cenc: Vec<u8> = row.get(2)?;
        let created_at: i64 = row.get(3)?;
        let title = decrypt(key, &tenc).map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decrypt failed",
            )))
        })?;
        let content = decrypt(key, &cenc).map_err(|_| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decrypt failed",
            )))
        })?;
        Ok(Note { id, title, content, created_at })
    })?;
    let mut notes = Vec::new();
    for n in rows {
        notes.push(n?);
    }
    Ok(notes)
}

pub fn update_note(
    conn: &Connection,
    key: &[u8; KEY_LEN],
    id: i64,
    title: &str,
    content: &str,
) -> SqlResult<()> {
    let tenc = encrypt(key, title.as_bytes());
    let cenc = encrypt(key, content.as_bytes());
    conn.execute(
        "UPDATE notes SET title_enc = ?1, content_enc = ?2 WHERE id = ?3",
        params![tenc.as_slice(), cenc.as_slice(), id],
    )?;
    let _ = conn.execute("PRAGMA wal_checkpoint(FULL)", []);
    Ok(())
}

pub fn delete_note(conn: &Connection, id: i64) -> SqlResult<()> {
    conn.execute("DELETE FROM notes WHERE id = ?1", params![id])?;
    let _ = conn.execute("PRAGMA wal_checkpoint(FULL)", []);
    Ok(())
}
