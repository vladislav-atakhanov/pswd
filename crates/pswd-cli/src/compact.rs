use std::{
    fs::{self, OpenOptions},
    io::Result,
    path::PathBuf,
};

use pswd_core::{Password, Storage};

use crate::{
    colors,
    utils::{
        StoragePath, create_private_new, lock_storage, prompt_password, real_storage_path,
        sync_parent_directory,
    },
};

/// Repacks `storage_path` into a fresh container without the append-only
/// garbage and atomically replaces the old file via a `.new` tmp file.
/// The master password stays the same.
pub fn compact_with(storage_path: &StoragePath, master: &Password) -> Result<Option<String>> {
    compact_with_kdf(storage_path, master, None)
}

fn compact_with_kdf(
    storage_path: &StoragePath,
    master: &Password,
    kdf_parameters: Option<pswd_core::KdfParameters>,
) -> Result<Option<String>> {
    let path = real_storage_path(storage_path.as_ref())?;
    let before = fs::metadata(&path)?.len();
    let file = OpenOptions::new().read(true).open(&path)?;
    let mut old = Storage::open(file, master)?;

    let mut tmp: PathBuf = path.clone();
    tmp.as_mut_os_string().push(".new");
    // Never delete a pre-existing `.new`: it may be someone else's file. A stale
    // temp from a crash must be removed by hand.
    let new_file = create_private_new(&tmp)?;
    let result = (|| {
        let mut new = match kdf_parameters {
            Some(parameters) => Storage::init_with_kdf_parameters(new_file, master, parameters)?,
            None => Storage::init(new_file, master)?,
        };
        pswd_core::copy_all(&mut old, &mut new)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(old); // release source handle before rename (Windows can't replace an open file)
    let after = fs::metadata(&tmp)?.len();
    // shortcut: only the named hard link is replaced, upgrade if that matters
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // Make the rename itself durable, not just the file contents.
    sync_parent_directory(&path)?;

    Ok(Some(format!(
        "Compacted {} ({} -> {} bytes)",
        colors::path(storage_path),
        before,
        after
    )))
}

pub fn compact(storage_path: &StoragePath) -> Result<()> {
    let master = prompt_password(format!("Password for {}: ", colors::path(storage_path)))?;
    let _lock = lock_storage(storage_path)?;
    if let Some(message) = compact_with(storage_path, &master)? {
        println!("{message}");
    }
    Ok(())
}

pub fn recover_with(storage_path: &StoragePath, master: &Password) -> Result<Option<String>> {
    let mut storage = Storage::open(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(storage_path.as_ref())?,
        master,
    )?;
    if storage.recover()? {
        Ok(Some(format!(
            "Restored previous snapshot in {}",
            colors::path(storage_path)
        )))
    } else {
        Ok(Some(format!(
            "No recovery needed for {}",
            colors::path(storage_path)
        )))
    }
}

pub fn recover(storage_path: &StoragePath) -> Result<Option<String>> {
    let master = prompt_password(format!("Password for {}: ", colors::path(storage_path)))?;
    let _lock = lock_storage(storage_path)?;
    recover_with(storage_path, &master)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pswd_core::{KdfParameters, Storage};
    use std::{
        fs::File,
        io::{ErrorKind, Read},
        path::Path,
    };

    const MASTER: &str = "master";
    const TEST_KDF: KdfParameters = KdfParameters {
        memory_cost: 8,
        time_cost: 1,
        parallelism: 1,
    };

    fn master_password() -> Password {
        Password::from(MASTER.to_string())
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pswd-compact-test-{}-{}", std::process::id(), name))
    }

    fn tmp_path(path: &Path) -> PathBuf {
        let mut tmp = path.to_owned();
        tmp.as_mut_os_string().push(".new");
        tmp
    }

    fn clean(path: &Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(tmp_path(path));
    }

    fn insert_garbage(path: &Path, master: &str) {
        let mut storage =
            Storage::init_with_kdf_parameters(File::create_new(path).unwrap(), master, TEST_KDF)
                .unwrap();
        for i in 0..8 {
            let content = vec![i as u8; 128];
            storage
                .insert(
                    "alpha",
                    &mut content.as_slice(),
                    std::time::Duration::from_secs(60 * (i + 1)),
                )
                .unwrap();
        }
    }

    #[test]
    fn compact_refuses_to_touch_existing_new_file() {
        let path = temp_path("vault.pswd");
        let tmp = tmp_path(&path);
        clean(&path);
        let master = master_password();

        insert_garbage(&path, MASTER);
        fs::write(&tmp, b"important file").unwrap();
        let storage_path = path.to_string_lossy().parse().unwrap();
        let err = compact_with_kdf(&storage_path, &master, Some(TEST_KDF)).unwrap_err();

        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&tmp).unwrap(), b"important file");

        // The vault itself is untouched and still opens.
        let mut storage = Storage::open(fs::File::open(&path).unwrap(), &master).unwrap();
        let names: Vec<_> = storage
            .search("")
            .unwrap()
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["alpha"]);
        drop(storage);
        clean(&path);
    }

    #[test]
    fn compact_shrinks_after_mutations() {
        let path = temp_path("grow.pswd");
        clean(&path);
        let master = master_password();

        insert_garbage(&path, MASTER);
        let before = fs::metadata(&path).unwrap().len();
        compact_with_kdf(
            &path.to_string_lossy().parse().unwrap(),
            &master,
            Some(TEST_KDF),
        )
        .unwrap();
        let after = fs::metadata(&path).unwrap().len();

        assert!(
            after < before,
            "compacted file should be smaller: {after} < {before}"
        );
        assert!(!tmp_path(&path).exists());
        clean(&path);
    }

    #[test]
    fn compact_replaces_file_and_can_run_again() {
        // Regression: compact must release the source handle before rename (Windows can't
        // replace an open file) and must leave a reopenable vault at the original path.
        let path = temp_path("twice.pswd");
        clean(&path);
        let master = master_password();

        insert_garbage(&path, MASTER);
        compact_with_kdf(
            &path.to_string_lossy().parse().unwrap(),
            &master,
            Some(TEST_KDF),
        )
        .unwrap();
        compact_with_kdf(
            &path.to_string_lossy().parse().unwrap(),
            &master,
            Some(TEST_KDF),
        )
        .unwrap();

        assert!(!tmp_path(&path).exists());
        let mut storage = Storage::open(fs::File::open(&path).unwrap(), &master).unwrap();
        let names: Vec<_> = storage
            .search("")
            .unwrap()
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["alpha"]);
        clean(&path);
    }

    #[test]
    fn compact_builds_a_dense_tree_for_many_entries() {
        const N: usize = 40;
        let path = temp_path("dense.pswd");
        clean(&path);
        let master = master_password();

        // Source is what N individual inserts produce.
        let mut storage =
            Storage::init_with_kdf_parameters(File::create_new(&path).unwrap(), MASTER, TEST_KDF)
                .unwrap();
        for i in 0..N {
            let content = format!("secret-{i}");
            storage
                .insert(
                    &format!("entry-{i:03}"),
                    &mut content.as_bytes(),
                    std::time::Duration::from_secs(60 * (i as u64 + 1)),
                )
                .unwrap();
        }
        drop(storage);
        let inserted_size = fs::metadata(&path).unwrap().len();

        compact_with_kdf(
            &path.to_string_lossy().parse().unwrap(),
            &master,
            Some(TEST_KDF),
        )
        .unwrap();
        let compacted_size = fs::metadata(&path).unwrap().len();

        assert!(
            compacted_size * 2 < inserted_size,
            "bulk rebuild should be clearly denser: {compacted_size} vs {inserted_size}"
        );

        let mut storage = Storage::open(fs::File::open(&path).unwrap(), &master).unwrap();
        let entries = storage.search("").unwrap();
        assert_eq!(entries.len(), N);
        for i in 0..N {
            let name = format!("entry-{i:03}");
            let mut content = String::new();
            storage
                .read(&name)
                .unwrap()
                .read_to_string(&mut content)
                .unwrap();
            assert_eq!(content, format!("secret-{i}"));
        }
        drop(storage);
        clean(&path);
    }

    #[cfg(unix)]
    #[test]
    fn compact_read_only_vault() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path("readonly.pswd");
        clean(&path);
        insert_garbage(&path, MASTER);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();

        compact_with_kdf(
            &path.to_string_lossy().parse().unwrap(),
            &master_password(),
            Some(TEST_KDF),
        )
        .unwrap();

        assert!(fs::metadata(&path).unwrap().permissions().mode() & 0o777 != 0o400);
        clean(&path);
    }

    #[cfg(unix)]
    #[test]
    fn compacted_vault_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path("private.pswd");
        clean(&path);
        insert_garbage(&path, MASTER);
        compact_with_kdf(
            &path.to_string_lossy().parse().unwrap(),
            &master_password(),
            Some(TEST_KDF),
        )
        .unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        clean(&path);
    }

    #[cfg(unix)]
    #[test]
    fn compact_keeps_symlink_and_updates_its_target() {
        use std::os::unix::fs::symlink;

        let target = temp_path("symlink-target.pswd");
        let alias_dir = temp_path("symlink-alias-dir");
        let alias = alias_dir.join("vault.pswd");
        clean(&target);
        let _ = fs::remove_file(&alias);
        let _ = fs::remove_dir_all(&alias_dir);
        fs::create_dir(&alias_dir).unwrap();
        insert_garbage(&target, MASTER);
        symlink(&target, &alias).unwrap();

        let master = master_password();
        compact_with_kdf(
            &alias.to_string_lossy().parse().unwrap(),
            &master,
            Some(TEST_KDF),
        )
        .unwrap();

        assert!(
            fs::symlink_metadata(&alias)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&alias).unwrap(), target);
        let mut storage = Storage::open(fs::File::open(&target).unwrap(), &master).unwrap();
        let names: Vec<_> = storage
            .search("")
            .unwrap()
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["alpha"]);
        drop(storage);

        let _ = fs::remove_file(&alias);
        clean(&target);
        let _ = fs::remove_dir_all(&alias_dir);
    }

    #[test]
    fn recover_with_reports_no_snapshot() {
        let path = temp_path("recover.pswd");
        clean(&path);
        insert_garbage(&path, MASTER);
        let message =
            recover_with(&path.to_string_lossy().parse().unwrap(), &master_password()).unwrap();
        assert!(message.unwrap().contains("No recovery needed"));
        clean(&path);
    }

    #[test]
    fn compact_nonexistent_path_errors_no_tmp() {
        let path = temp_path("missing.pswd");
        clean(&path);
        let tmp = tmp_path(&path);

        let storage_path = path.to_string_lossy().parse().unwrap();
        let err = compact_with(&storage_path, &master_password()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(!tmp.exists());
        clean(&path);
    }
}
