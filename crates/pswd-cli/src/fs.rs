use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufRead, Error, ErrorKind, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};

use pswd_core::{Password, Storage};

use crate::{
    args::FsCommands,
    clipboard,
    utils::{StoragePath, display_name, lock_storage, lock_storage_shared, open, open_write},
};

/// Outcome of a VFS command. `NeedPassword` means the caller must retry with
/// `--password-stdin`; the top-level dispatcher turns it into the plugin's exit
/// code 2. Exit is kept out of this module so the logic stays testable.
pub(crate) enum FsOutcome {
    Done,
    NeedPassword,
}

pub(crate) fn run(command: FsCommands, path: &StoragePath, timeout: u64) -> io::Result<FsOutcome> {
    match command {
        FsCommands::List {
            prefix,
            password_stdin,
        } => list(path, prefix.as_deref().unwrap_or(""), password_stdin),
        FsCommands::Get {
            name,
            password_stdin,
        } => get(path, &name, password_stdin),
        FsCommands::Put {
            name,
            password_stdin,
        } => put(path, &name, password_stdin),
        FsCommands::Rm {
            name,
            password_stdin,
        } => rm(path, &name, password_stdin),
        FsCommands::Rmdir {
            prefix,
            password_stdin,
        } => rmdir(path, &prefix, password_stdin),
        FsCommands::Mv {
            old,
            new,
            password_stdin,
        } => mv(path, &old, &new, password_stdin),
        FsCommands::Mvdir {
            old,
            new,
            password_stdin,
        } => mvdir(path, &old, &new, password_stdin),
        FsCommands::Mkdir {
            name,
            password_stdin,
        } => mkdir(path, &name, password_stdin),
        FsCommands::Clip {
            name,
            password_stdin,
        } => clip(path, &name, password_stdin, timeout),
    }
}

fn runtime_dir() -> Option<std::path::PathBuf> {
    // XDG_RUNTIME_DIR on Linux; other platforms only get a cache directory.
    // The cache holds entry names, never the password or contents.
    dirs::runtime_dir().or_else(dirs::cache_dir)
}

fn list(path: &StoragePath, prefix: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    let names = if password_stdin {
        let master = read_password_stdin()?;
        let _lock = lock_storage_shared(path)?;
        let mut storage = open(path, &master)?;
        let names = inventory(&mut storage)?;
        let _ = cache::store(path.as_ref(), &names, runtime_dir().as_deref());
        names
    } else {
        // The cache path opens no vault and never prompts.
        match cache::load(path.as_ref(), runtime_dir().as_deref()) {
            Some(names) => names,
            None => return Ok(FsOutcome::NeedPassword),
        }
    };
    let mut out = io::stdout().lock();
    write_frames(&mut out, &filtered(&names, prefix))?;
    out.flush()?;
    Ok(FsOutcome::Done)
}

fn get(path: &StoragePath, name: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    let master = read_password_stdin()?;
    let _lock = lock_storage_shared(path)?;
    let mut storage = open(path, &master)?;
    let mut out = io::stdout().lock();
    io::copy(&mut storage.read(name)?, &mut out)?;
    out.flush()?;
    Ok(FsOutcome::Done)
}

fn put(path: &StoragePath, name: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    validate_target(name)?;
    let (master, content) = read_password_and_content()?;
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, &master)?;
    let target = name.to_lowercase();
    let mut predicted = names_of(&inventory(&mut storage)?);
    predicted.retain(|existing| existing.to_lowercase() != target);
    predicted.push(name.to_owned());
    ensure_no_file_dir_conflict(&predicted)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?;
    storage.insert(name, &mut content.as_slice(), now)?;
    refresh_cache(path, &mut storage);
    Ok(FsOutcome::Done)
}

fn rm(path: &StoragePath, name: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    let master = read_password_stdin()?;
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, &master)?;
    storage.remove(name)?;
    refresh_cache(path, &mut storage);
    Ok(FsOutcome::Done)
}

fn rmdir(path: &StoragePath, prefix: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    let master = read_password_stdin()?;
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, &master)?;
    remove_dir(&mut storage, prefix)?;
    refresh_cache(path, &mut storage);
    Ok(FsOutcome::Done)
}

fn mv(path: &StoragePath, old: &str, new: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    validate_target(new)?;
    let master = read_password_stdin()?;
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, &master)?;
    let old_norm = old.to_lowercase();
    let mut predicted = names_of(&inventory(&mut storage)?);
    for name in &mut predicted {
        if name.to_lowercase() == old_norm {
            *name = new.to_owned();
        }
    }
    ensure_no_file_dir_conflict(&predicted)?;
    storage.rename(old, new)?;
    refresh_cache(path, &mut storage);
    Ok(FsOutcome::Done)
}

fn mvdir(path: &StoragePath, old: &str, new: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    validate_target(new)?;
    let master = read_password_stdin()?;
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, &master)?;
    let old_norm = old.to_lowercase();
    let mut predicted = Vec::new();
    for (name, _) in inventory(&mut storage)? {
        if is_in_prefix(&name, &old_norm) {
            predicted.push(format!("{new}{}", suffix_after_prefix(&name, &old_norm)));
        } else {
            predicted.push(name);
        }
    }
    ensure_no_file_dir_conflict(&predicted)?;
    storage.rename_prefix(old, new)?;
    refresh_cache(path, &mut storage);
    Ok(FsOutcome::Done)
}

fn mkdir(path: &StoragePath, name: &str, password_stdin: bool) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    let master = read_password_stdin()?;
    let _lock = lock_storage_shared(path)?;
    let mut storage = open(path, &master)?;
    let names = inventory(&mut storage)?;
    let target = name.to_lowercase();
    if let Some((file, _)) = names
        .iter()
        .find(|(existing, _)| existing.to_lowercase() == target)
    {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("'{name}' is a file, not a directory (conflicts with '{file}')"),
        ));
    }
    let mut rest = target.as_str();
    while let Some(position) = rest.rfind('/') {
        rest = &rest[..position];
        if let Some((file, _)) = names
            .iter()
            .find(|(existing, _)| existing.to_lowercase() == rest)
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("file '{file}' is in the way of '{name}'"),
            ));
        }
    }
    Ok(FsOutcome::Done)
}

fn clip(
    path: &StoragePath,
    name: &str,
    password_stdin: bool,
    timeout: u64,
) -> io::Result<FsOutcome> {
    if !password_stdin {
        return Ok(FsOutcome::NeedPassword);
    }
    let master = read_password_stdin()?;
    let _lock = lock_storage_shared(path)?;
    let mut storage = open(path, &master)?;
    let mut content = Vec::new();
    storage.read(name)?.read_to_end(&mut content)?;
    let line = content
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line =
        std::str::from_utf8(line).map_err(|error| Error::new(ErrorKind::InvalidData, error))?;
    let message = clipboard::copy(display_name(name), line, timeout)?;
    eprintln!("{message}");
    Ok(FsOutcome::Done)
}

fn remove_dir(storage: &mut Storage<File>, prefix: &str) -> io::Result<()> {
    storage.remove_prefix(prefix)?;
    Ok(())
}

fn inventory(storage: &mut Storage<File>) -> io::Result<Vec<(String, u64)>> {
    storage
        .search_iter("")?
        .map(|entry| entry.map(|(name, modified)| (name.as_str().to_owned(), modified.as_secs())))
        .collect()
}

fn names_of(names: &[(String, u64)]) -> Vec<String> {
    names.iter().map(|(name, _)| name.clone()).collect()
}

fn refresh_cache(path: &StoragePath, storage: &mut Storage<File>) {
    if let Ok(names) = inventory(storage) {
        // Best effort: a successful vault mutation must not fail because the
        // disposable name cache could not be written.
        let _ = cache::store(path.as_ref(), &names, runtime_dir().as_deref());
    }
}

fn filtered(names: &[(String, u64)], prefix: &str) -> Vec<(String, u64)> {
    names
        .iter()
        .filter(|(name, _)| matches_prefix(name, prefix))
        .cloned()
        .collect()
}

fn matches_prefix(name: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    let name = name.to_lowercase();
    let prefix = prefix.to_lowercase();
    name == prefix
        || name
            .get(prefix.len()..)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn write_frames(out: &mut impl Write, names: &[(String, u64)]) -> io::Result<()> {
    for (name, seconds) in names {
        out.write_all(name.as_bytes())?;
        out.write_all(&[0])?;
        write!(out, "{seconds}")?;
        out.write_all(&[0])?;
    }
    Ok(())
}

fn read_password_stdin() -> io::Result<Password> {
    let stdin = io::stdin();
    let mut lock = stdin.lock();
    read_password_line(&mut lock)
}

fn read_password_and_content() -> io::Result<(Password, Vec<u8>)> {
    let stdin = io::stdin();
    let mut lock = stdin.lock();
    let password = read_password_line(&mut lock)?;
    let mut content = Vec::new();
    lock.read_to_end(&mut content)?;
    Ok((password, content))
}

fn read_password_line(reader: &mut impl BufRead) -> io::Result<Password> {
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

fn validate_target(name: &str) -> io::Result<()> {
    if name.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput, "name is empty"));
    }
    if name.contains('\0') {
        return Err(Error::new(ErrorKind::InvalidInput, "name contains NUL"));
    }
    Ok(())
}

/// No exact entry may be a proper ancestor of another, and no two entries may
/// share a name after case folding. Reports both keys on a conflict.
fn ensure_no_file_dir_conflict(names: &[String]) -> io::Result<()> {
    let mut by_lower: HashMap<String, &str> = HashMap::with_capacity(names.len());
    for name in names {
        let lower = name.to_lowercase();
        if let Some(first) = by_lower.get(&lower) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("duplicate key '{first}' and '{name}'"),
            ));
        }
        by_lower.insert(lower, name);
    }
    for name in names {
        let lower = name.to_lowercase();
        let mut end = lower.len();
        while let Some(position) = lower[..end].rfind('/') {
            let ancestor = &lower[..position];
            if let Some(file) = by_lower.get(ancestor) {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("file '{file}' is in the way of '{name}'"),
                ));
            }
            end = position;
        }
    }
    Ok(())
}

fn is_in_prefix(name: &str, prefix_norm: &str) -> bool {
    let name = name.to_lowercase();
    name == prefix_norm
        || name
            .get(prefix_norm.len()..)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns the original-cased part of `name` after the case-insensitive
/// `prefix`, matching the core rename behaviour without slicing a lowercased
/// string at a byte boundary that may not exist in the original.
fn suffix_after_prefix(name: &str, prefix: &str) -> String {
    let mut lowered = String::new();
    for (index, character) in name.char_indices() {
        lowered.extend(character.to_lowercase());
        if lowered == prefix {
            return name[index + character.len_utf8()..].to_owned();
        }
        if lowered.len() >= prefix.len() && !prefix.starts_with(&lowered) {
            break;
        }
    }
    name.to_lowercase()[prefix.len()..].to_owned()
}

/// Names-only cache of the vault inventory. The password and entry contents are
/// never stored; the file is a disposable hint used by the VFS plugin.
mod cache {
    use std::{
        fs::File,
        io::{self, Error, ErrorKind, Write},
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
        time::UNIX_EPOCH,
    };

    use sha2::{Digest, Sha256};

    use crate::utils::create_private_new;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    pub(super) fn load(vault: &Path, runtime_dir: Option<&Path>) -> Option<Vec<(String, u64)>> {
        let (path, canonical) = cache_path(vault, runtime_dir?)?;
        let (len, mtime) = metadata_stamp(&std::fs::metadata(canonical).ok()?)?;
        let bytes = std::fs::read(path).ok()?;
        parse(&bytes, len, mtime)
    }

    pub(super) fn store(
        vault: &Path,
        names: &[(String, u64)],
        runtime_dir: Option<&Path>,
    ) -> io::Result<()> {
        let Some(runtime_dir) = runtime_dir else {
            return Ok(());
        };
        let Some((path, canonical)) = cache_path(vault, runtime_dir) else {
            return Ok(());
        };
        let (len, mtime) = metadata_stamp(&std::fs::metadata(canonical)?).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "vault modification time unavailable",
            )
        })?;
        let dir = path.parent().expect("cache file has a parent");
        create_private_dir(dir)?;
        let temp = dir.join(format!(
            ".{}.{}.{}.tmp",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("cache"),
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        ));
        let result = write_cache(create_private_new(&temp)?, len, mtime, names);
        let result = result.and_then(|()| std::fs::rename(&temp, &path));
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        result
    }

    fn cache_path(vault: &Path, runtime_dir: &Path) -> Option<(PathBuf, PathBuf)> {
        let canonical = std::fs::canonicalize(vault).ok()?;
        let hash = Sha256::digest(canonical.to_string_lossy().as_bytes())
            .iter()
            .fold(String::with_capacity(64), |mut text, byte| {
                use std::fmt::Write as _;
                let _ = write!(text, "{byte:02x}");
                text
            });
        Some((
            runtime_dir.join("pswd-fs").join(format!("{hash}.names")),
            canonical,
        ))
    }

    fn metadata_stamp(metadata: &std::fs::Metadata) -> Option<(u64, u128)> {
        let mtime = metadata
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_nanos();
        Some((metadata.len(), mtime))
    }

    fn create_private_dir(dir: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(dir)
        }
    }

    fn write_cache(file: File, len: u64, mtime: u128, names: &[(String, u64)]) -> io::Result<()> {
        let mut writer = std::io::BufWriter::new(file);
        writeln!(writer, "v1 {len} {mtime}")?;
        for (name, seconds) in names {
            writer.write_all(name.as_bytes())?;
            writer.write_all(&[0])?;
            write!(writer, "{seconds}")?;
            writer.write_all(&[0])?;
        }
        writer.flush()?;
        writer.get_ref().sync_all()
    }

    fn parse(bytes: &[u8], len: u64, mtime: u128) -> Option<Vec<(String, u64)>> {
        let newline = bytes.iter().position(|byte| *byte == b'\n')?;
        let header = std::str::from_utf8(&bytes[..newline]).ok()?;
        let mut fields = header.split(' ');
        if fields.next()? != "v1" {
            return None;
        }
        let stored_len: u64 = fields.next()?.parse().ok()?;
        let stored_mtime: u128 = fields.next()?.parse().ok()?;
        if fields.next().is_some() || stored_len != len || stored_mtime != mtime {
            return None;
        }
        let mut names = Vec::new();
        let mut rest = &bytes[newline + 1..];
        while !rest.is_empty() {
            let name_end = rest.iter().position(|byte| *byte == 0)?;
            let name = std::str::from_utf8(&rest[..name_end]).ok()?;
            rest = &rest[name_end + 1..];
            let seconds_end = rest.iter().position(|byte| *byte == 0)?;
            let seconds = std::str::from_utf8(&rest[..seconds_end])
                .ok()?
                .parse()
                .ok()?;
            rest = &rest[seconds_end + 1..];
            names.push((name.to_owned(), seconds));
        }
        Some(names)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::PathBuf,
        time::{Duration, UNIX_EPOCH},
    };

    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pswd-fs-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn nul_frames_round_trip_special_names() {
        let dir = temp_dir("frames");
        let vault = dir.join("vault.pswd");
        fs::write(&vault, b"vault").unwrap();
        let names = vec![
            ("with space".to_owned(), 1),
            ("файл".to_owned(), 2),
            ("mail/gmail".to_owned(), 3),
        ];

        cache::store(&vault, &names, Some(&dir)).unwrap();
        assert_eq!(cache::load(&vault, Some(&dir)).unwrap(), names);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_dir_conflicts_are_rejected() {
        // `mail` is a proper ancestor of `mail/gmail`, so the invariant rejects
        // it; a slash-containing name is fine when no exact ancestor exists.
        assert!(
            ensure_no_file_dir_conflict(&["mailer".to_owned(), "mail/gmail".to_owned()]).is_ok()
        );

        let error =
            ensure_no_file_dir_conflict(&["mail".to_owned(), "mail/x".to_owned()]).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("mail") && message.contains("mail/x"));

        let error =
            ensure_no_file_dir_conflict(&["Mail".to_owned(), "mail".to_owned()]).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("Mail") && message.contains("mail"));

        assert!(ensure_no_file_dir_conflict(&["mailer".to_owned(), "mail/x".to_owned()]).is_ok());
    }

    #[test]
    fn cache_invalidates_when_vault_length_changes() {
        let dir = temp_dir("cache-len");
        let vault = dir.join("vault.pswd");
        fs::write(&vault, b"one").unwrap();
        let names = vec![("alpha".to_owned(), 7)];
        cache::store(&vault, &names, Some(&dir)).unwrap();
        assert_eq!(cache::load(&vault, Some(&dir)).unwrap(), names);

        fs::write(&vault, b"much longer content").unwrap();
        assert!(cache::load(&vault, Some(&dir)).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_invalidates_when_vault_mtime_changes() {
        let dir = temp_dir("cache-mtime");
        let vault = dir.join("vault.pswd");
        fs::write(&vault, b"same length").unwrap();
        let names = vec![("alpha".to_owned(), 7)];
        cache::store(&vault, &names, Some(&dir)).unwrap();
        assert_eq!(cache::load(&vault, Some(&dir)).unwrap(), names);

        let file = fs::OpenOptions::new().write(true).open(&vault).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_secs(12345))
            .unwrap();
        drop(file);
        assert!(cache::load(&vault, Some(&dir)).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_disabled_without_runtime_dir() {
        let dir = temp_dir("cache-none");
        let vault = dir.join("vault.pswd");
        fs::write(&vault, b"vault").unwrap();
        let names = vec![("alpha".to_owned(), 7)];

        cache::store(&vault, &names, None).unwrap();
        assert!(cache::load(&vault, None).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rmdir_absent_prefix_is_success() {
        let path = crate::test_util::temp_path("vfs-rmdir.pswd");
        let mut storage = crate::test_util::make_storage(&path, b"secret");

        remove_dir(&mut storage, "mail").unwrap();
        assert!(storage.exists("test.txt").unwrap());

        let _ = fs::remove_file(path);
    }
}
