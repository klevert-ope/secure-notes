use crate::db::{
    delete_note, init_vault, insert_note, list_notes, open_db, try_unlock, update_note,
    vault_needs_creation, db_path, Note,
};
pub use crate::db::UnlockError;
use rusqlite::Result as SqlResult;
use std::ops::Deref;
use zeroize::Zeroizing;

const KEY_LEN: usize = 32;

/// Manages application state and coordinates database access. 
/// Encapsulates the encryption key, ensuring it stays in memory only while the vault is unlocked.
pub struct AppState {
    db: rusqlite::Connection,
    key: Option<Zeroizing<[u8; KEY_LEN]>>,
}

impl AppState {
    pub fn new() -> SqlResult<Self> {
        let path = db_path();
        let db = open_db(&path)?;
        Ok(AppState { db, key: None })
    }

    pub fn vault_needs_creation(&self) -> SqlResult<bool> {
        vault_needs_creation(&self.db)
    }

    pub fn init_vault(&mut self, password: &str) -> SqlResult<()> {
        let key = init_vault(&self.db, password)?;
        self.key = Some(key);
        Ok(())
    }

    pub fn unlock(&mut self, password: &str) -> Result<(), UnlockError> {
        let key = try_unlock(&self.db, password)?;
        self.key = Some(key);
        Ok(())
    }

    pub fn lock(&mut self) {
        self.key = None;
    }

    #[allow(dead_code)]
    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    fn key(&self) -> SqlResult<&[u8; KEY_LEN]> {
        self.key
            .as_ref()
            .map(|z| z.deref())
            .ok_or_else(|| rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::new(std::io::ErrorKind::Other, "vault locked"))))
    }

    pub fn save_note(&self, title: &str, content: &str) -> SqlResult<()> {
        insert_note(&self.db, self.key()?, title, content)?;
        Ok(())
    }

    pub fn list_notes(&self) -> SqlResult<Vec<Note>> {
        list_notes(&self.db, self.key()?)
    }

    pub fn update_note(&self, id: i64, title: &str, content: &str) -> SqlResult<()> {
        update_note(&self.db, self.key()?, id, title, content)
    }

    pub fn delete_note(&self, id: i64) -> SqlResult<()> {
        delete_note(&self.db, id)
    }
}
