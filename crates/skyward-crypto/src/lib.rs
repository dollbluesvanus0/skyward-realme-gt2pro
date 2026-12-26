pub mod encryption;
pub mod fscrypt;
pub mod gatekeeper;
pub mod keystore;
pub mod locksettings;
pub mod sharedsecret;
pub mod token;
pub mod user;
pub mod weaver;

#[cfg(target_os = "android")]
pub mod data;
#[cfg(target_os = "android")]
pub mod keymint;
#[cfg(target_os = "android")]
pub mod keystore2;

#[cfg(target_os = "android")]
impl keystore::Decryptor for keymint::KeyMint<'_> {
    fn gcm_decrypt(&self, key_blob: &[u8], app_id: &[u8], nonce: &[u8], body: &[u8]) -> anyhow::Result<Vec<u8>> {
        // The keys unwrapped this way belong to the phone rather than to
        // any user, so none of them is guarded by a screen lock.
        keymint::KeyMint::gcm_decrypt(self, key_blob, app_id, nonce, body, None)
    }
}

/// Read-only access to SQLite databases that may have uncheckpointed `-wal` or
/// `-journal` sidecar files without modifying the original database directory.
pub(crate) mod sqlite {
    use anyhow::{Context, Result};
    use std::ffi::OsString;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct ReadOnlyDb {
        pub(crate) conn: rusqlite::Connection,
        _temp: Option<TempDir>,
    }

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sidecar(database: &Path, suffix: &str) -> PathBuf {
        let mut name = OsString::from(database.as_os_str());
        name.push(suffix);
        PathBuf::from(name)
    }

    fn has_data(path: &Path) -> bool {
        fs::metadata(path).is_ok_and(|m| m.len() > 0)
    }

    fn encode_uri_path(path: &str) -> String {
        let mut out = String::with_capacity(path.len());
        for b in path.bytes() {
            match b {
                b'%' => out.push_str("%25"),
                b'?' => out.push_str("%3F"),
                b'#' => out.push_str("%23"),
                _ => out.push(b as char),
            }
        }
        out
    }

    fn make_temp_dir() -> Result<TempDir> {
        use std::os::unix::fs::PermissionsExt;
        loop {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("skyward-sqlite-{}-{id}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => {
                    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
                    return Ok(TempDir(dir));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e).with_context(|| format!("create {}", dir.display())),
            }
        }
    }

    fn copy_private(from: &Path, to: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        fs::copy(from, to).with_context(|| format!("copy {} to {}", from.display(), to.display()))?;
        let _ = fs::set_permissions(to, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    pub(crate) fn open_read_only(database: &Path) -> Result<ReadOnlyDb> {
        let wal = sidecar(database, "-wal");
        let journal = sidecar(database, "-journal");
        if !has_data(&wal) && !has_data(&journal) {
            let encoded = encode_uri_path(database.to_str().with_context(|| format!("{} is not valid UTF-8", database.display()))?);
            let at = format!("file:{encoded}?immutable=1");
            let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI;
            let conn = rusqlite::Connection::open_with_flags(&at, flags).with_context(|| format!("open {}", database.display()))?;
            return Ok(ReadOnlyDb { conn, _temp: None });
        }

        // SQLite's `?immutable=1` skips WAL and rollback journals entirely.
        // Replay them on a private temporary copy so `/data` stays untouched.
        let temp = make_temp_dir()?;
        let name = database.file_name().with_context(|| format!("{} names no file", database.display()))?;
        let copied = temp.0.join(name);
        copy_private(database, &copied)?;
        for suffix in ["-wal", "-journal"] {
            let src = sidecar(database, suffix);
            if has_data(&src) {
                let mut dst_name = OsString::from(name);
                dst_name.push(suffix);
                copy_private(&src, &temp.0.join(dst_name))?;
            }
        }
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE;
        let conn = rusqlite::Connection::open_with_flags(&copied, flags).with_context(|| format!("open copy of {}", database.display()))?;
        Ok(ReadOnlyDb { conn, _temp: Some(temp) })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn reads_uncheckpointed_wal_without_touching_source() {
            let temp = make_temp_dir().unwrap();
            let path = temp.0.join("store#1?.db");
            let writer = rusqlite::Connection::open(&path).unwrap();
            writer.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE kv (k TEXT, v TEXT);").unwrap();
            writer.execute("INSERT INTO kv VALUES ('old', '1')", ()).unwrap();
            writer.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
            writer.execute("INSERT INTO kv VALUES ('new', '2')", ()).unwrap();
            assert!(has_data(&sidecar(&path, "-wal")));
            let wal_before = fs::read(sidecar(&path, "-wal")).unwrap();
            let db_before = fs::read(&path).unwrap();

            let db = open_read_only(&path).unwrap();
            let got: String = db.conn.query_row("SELECT v FROM kv WHERE k = 'new'", [], |r| r.get(0)).unwrap();
            assert_eq!(got, "2");
            let copy_dir = db._temp.as_ref().unwrap().0.clone();
            drop(db);
            assert!(!copy_dir.exists());
            assert_eq!(fs::read(&path).unwrap(), db_before);
            assert_eq!(fs::read(sidecar(&path, "-wal")).unwrap(), wal_before);
            drop(writer);
        }

        #[test]
        fn opens_plain_db_with_uri_special_chars_immutable() {
            let temp = make_temp_dir().unwrap();
            let path = temp.0.join("plain#db?1.db");
            let writer = rusqlite::Connection::open(&path).unwrap();
            writer.execute_batch("CREATE TABLE kv (k TEXT, v TEXT); INSERT INTO kv VALUES ('a', 'b');").unwrap();
            drop(writer);
            let db = open_read_only(&path).unwrap();
            assert!(db._temp.is_none());
            let got: String = db.conn.query_row("SELECT v FROM kv WHERE k = 'a'", [], |r| r.get(0)).unwrap();
            assert_eq!(got, "b");
        }
    }
}
