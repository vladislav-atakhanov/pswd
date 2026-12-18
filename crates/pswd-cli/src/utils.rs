use std::{
    fs::{File, OpenOptions},
    io::{self, BufRead, Error, ErrorKind},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use pswd_core::{Password, Storage};
use sha2::{Digest, Sha256};

use crate::colors;

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            use std::fmt::Write as _;
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Time elapsed since the Unix epoch, used as the modification stamp.
pub fn now() -> io::Result<std::time::Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)
}

fn lock_storage_with(path: &StoragePath, shared: bool) -> io::Result<File> {
    // Resolve symlinks so an alias and the real vault share one lock. A path
    // that does not exist yet (first init) keeps its own location.
    let target = std::fs::canonicalize(path.as_ref()).unwrap_or_else(|_| path.as_ref().to_owned());
    let mut lock_path = target.as_os_str().to_owned();
    lock_path.push(".lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(&lock_path) {
        Ok(file) => file,
        // Read-only commands can still lock an existing lock file or read the vault if absent.
        Err(error) if shared => match OpenOptions::new().read(true).open(&lock_path) {
            Ok(file) => file,
            Err(lock_error) if lock_error.kind() == io::ErrorKind::NotFound => {
                return File::open(&target);
            }
            Err(_) => return Err(error),
        },
        Err(error) => return Err(error),
    };
    if shared {
        file.lock_shared()?;
    } else {
        file.lock()?;
    }
    Ok(file)
}

pub fn lock_storage(path: &StoragePath) -> io::Result<File> {
    lock_storage_with(path, false)
}

pub fn lock_storage_shared(path: &StoragePath) -> io::Result<File> {
    lock_storage_with(path, true)
}

pub fn require_storage(path: &StoragePath) -> io::Result<()> {
    if std::fs::exists(path.as_ref())? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Storage {} not found", colors::path(path)),
        ))
    }
}

const ENTRY_SUFFIX: &str = ".txt";

fn without_entry_suffix(name: &str) -> &str {
    name.get(name.len().saturating_sub(ENTRY_SUFFIX.len())..)
        .filter(|suffix| suffix.eq_ignore_ascii_case(ENTRY_SUFFIX))
        .map_or(name, |_| &name[..name.len() - ENTRY_SUFFIX.len()])
}

pub fn storage_name(name: &str) -> String {
    format!("{}{ENTRY_SUFFIX}", without_entry_suffix(name))
}

pub fn display_name(name: &str) -> &str {
    without_entry_suffix(name)
}

pub fn is_storage_name(name: &str) -> bool {
    without_entry_suffix(name).len() != name.len()
}

pub fn storage_password(path: &StoragePath, password_stdin: bool) -> io::Result<Password> {
    prompt_password(
        format!("Password for {}: ", colors::path(path)),
        password_stdin,
    )
}

pub fn open(path: &StoragePath, master: &Password) -> io::Result<Storage<File>> {
    Storage::open(File::open(path.as_ref())?, master)
}

pub fn open_write(path: &StoragePath, master: &Password) -> io::Result<Storage<File>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path.as_ref())?;
    Storage::open(file, master)
}

/// Creates a new file (failing if it exists) that only the owner can read and
/// write: mode 0600 on Unix, the platform default elsewhere.
pub fn create_private_new(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        File::create_new(path)
    }
}

/// Resolves the vault path through symlinks so the temp file and the rename
/// replace the real vault file, not the link pointing at it.
pub fn real_storage_path(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

/// Writes a replacement for `path` into a `.new` sibling and renames it over the
/// original once `write` succeeds. Returns the size of the replacement.
///
/// A pre-existing `.new` is never deleted: it may be someone else's file, and a
/// stale temp from a crash must be removed by hand.
pub fn replace_atomically(
    path: &Path,
    write: impl FnOnce(File) -> io::Result<()>,
) -> io::Result<u64> {
    let mut tmp: PathBuf = path.to_owned();
    tmp.as_mut_os_string().push(".new");
    let new_file = create_private_new(&tmp)?;
    if let Err(e) = write(new_file) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let after = std::fs::metadata(&tmp)?.len();
    // shortcut: only the named hard link is replaced, upgrade if that matters
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    // Make the rename itself durable, not just the file contents.
    sync_parent_directory(path)?;
    Ok(after)
}

pub fn sync_parent_directory(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    {
        File::open(parent)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        // FlushFileBuffers on a directory handle needs write access and fails with
        // access denied on a read-only handle; NTFS journals directory metadata itself.
        let _ = parent;
        Ok(())
    }
}

pub fn prompt_password(message: impl ToString, password_stdin: bool) -> io::Result<Password> {
    if password_stdin {
        return read_password_line(&mut io::stdin().lock());
    }
    let master = rpassword::prompt_password(message)?;
    Ok(Password::from(master))
}

/// Reads one line from `reader`, stripping a trailing `\n` or `\r\n`.
pub(crate) fn read_password_line(reader: &mut impl BufRead) -> io::Result<Password> {
    let mut password = Password::default();
    reader.read_line(&mut password)?;
    while password.ends_with('\n') || password.ends_with('\r') {
        password.pop();
    }
    if password.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput, "empty password"));
    }
    Ok(password)
}

#[derive(Debug, Clone)]
pub struct StoragePath(PathBuf);

impl Default for StoragePath {
    fn default() -> Self {
        Self(
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".vault.pswd"),
        )
    }
}

impl std::fmt::Display for StoragePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(home) = dirs::home_dir()
            && let Ok(relative) = self.0.strip_prefix(&home)
        {
            return Path::new("~").join(relative).display().fmt(f);
        }
        self.0.display().fmt(f)
    }
}
impl AsRef<Path> for StoragePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::str::FromStr for StoragePath {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let path = Path::new(s);
        if let Ok(rest) = path.strip_prefix("~")
            && let Some(home) = dirs::home_dir()
        {
            return Ok(Self(home.join(rest)));
        }
        Ok(Self(path.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_password_line_strips_endings_and_rejects_empty() {
        let read = |input: &str| read_password_line(&mut io::Cursor::new(input.as_bytes()));

        assert_eq!(read("secret\n").unwrap().as_str(), "secret");
        assert_eq!(read("secret\r\n").unwrap().as_str(), "secret");
        assert_eq!(read("secret").unwrap().as_str(), "secret");

        for empty in ["\n", "\r\n", ""] {
            let error = read(empty).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "input {empty:?}");
            assert_eq!(error.to_string(), "empty password", "input {empty:?}");
        }
    }

    #[test]
    fn lock_file_serializes_access_and_is_private() {
        let path = std::env::temp_dir().join(format!("pswd-lock-test-{}", std::process::id()));
        let storage_path: StoragePath = path.to_string_lossy().parse().unwrap();
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let _ = std::fs::remove_file(&lock_path);

        let lock = lock_storage(&storage_path).unwrap();
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(lock);
        contender.try_lock().unwrap();
        drop(contender);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_file(lock_path).unwrap();
    }

    #[test]
    fn shared_locks_coexist_and_block_exclusive_locks() {
        let path =
            std::env::temp_dir().join(format!("pswd-shared-lock-test-{}", std::process::id()));
        let storage_path: StoragePath = path.to_string_lossy().parse().unwrap();
        let lock_path = PathBuf::from(format!("{}.lock", path.display()));
        let _ = std::fs::remove_file(&lock_path);

        let first = lock_storage_shared(&storage_path).unwrap();
        let second = lock_storage_shared(&storage_path).unwrap();
        let contender = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(first);
        drop(second);
        contender.try_lock().unwrap();
        drop(contender);
        std::fs::remove_file(lock_path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lock_for_symlink_lives_next_to_the_target() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("pswd-lock-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let target = dir.join("real.pswd");
        let alias = dir.join("alias.pswd");
        std::fs::write(&target, b"x").unwrap();
        symlink(&target, &alias).unwrap();

        let storage_path: StoragePath = alias.to_string_lossy().parse().unwrap();
        let lock = lock_storage(&storage_path).unwrap();
        drop(lock);

        assert!(dir.join("real.pswd.lock").exists());
        assert!(!dir.join("alias.pswd.lock").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parent_directory_sync_succeeds() {
        let path = std::env::temp_dir().join(format!("pswd-sync-test-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        sync_parent_directory(&path).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn require_storage_rejects_missing_path() {
        let path: StoragePath = std::env::temp_dir()
            .join(format!("pswd-missing-storage-{}", std::process::id()))
            .to_string_lossy()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(path.as_ref());

        assert_eq!(
            require_storage(&path).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        std::fs::write(path.as_ref(), b"x").unwrap();
        require_storage(&path).unwrap();
        std::fs::remove_file(path.as_ref()).unwrap();
    }

    #[test]
    fn storage_path_parses_tilde_and_relative_forms() {
        let home = dirs::home_dir().unwrap();
        for (input, expected) in [
            ("~/vault.pswd", home.join("vault.pswd")),
            ("~", home),
            ("vault.pswd", PathBuf::from("vault.pswd")),
            ("~user/vault.pswd", PathBuf::from("~user/vault.pswd")),
        ] {
            let path: StoragePath = input.parse().unwrap();
            assert_eq!(path.as_ref(), expected, "input {input:?}");
        }
    }

    #[test]
    fn display_shortens_home() {
        let home = dirs::home_dir().unwrap();
        let path = StoragePath(home.join(".vault.pswd"));
        assert_eq!(
            path.to_string(),
            Path::new("~").join(".vault.pswd").display().to_string()
        );
    }

    #[test]
    fn default_round_trip_is_absolute() {
        let path: StoragePath = StoragePath::default().to_string().parse().unwrap();
        assert_eq!(path.as_ref(), StoragePath::default().as_ref());
        assert!(path.as_ref().is_absolute());
    }

    #[test]
    fn entry_names_round_trip_through_txt_suffix() {
        for (input, stored, shown) in [
            ("some", "some.txt", "some"),
            ("some.txt", "some.txt", "some"),
            ("Some.TXT", "Some.txt", "Some"),
            ("some.md", "some.md.txt", "some.md"),
            ("a.txt.txt", "a.txt.txt", "a.txt"),
            ("файл", "файл.txt", "файл"),
        ] {
            assert_eq!(storage_name(input), stored);
            assert_eq!(display_name(stored), shown);
            assert_eq!(storage_name(&storage_name(input)), stored);
        }
        assert!(is_storage_name("some.txt"));
        assert!(is_storage_name("some.TXT"));
        assert!(!is_storage_name("some"));
    }
}
