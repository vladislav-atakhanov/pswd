use std::{
    fs::OpenOptions,
    io::{Error, ErrorKind, Result},
    path::PathBuf,
};

use pswd_core::{Password, Storage, copy_all};

use crate::{
    colors,
    utils::{
        StoragePath, create_private_new, lock_storage, lock_storage_shared, prompt_password,
        real_storage_path, sync_parent_directory,
    },
};

fn get_master_password(r: &str, p: &str) -> Result<Password> {
    let password = prompt_password(r)?;

    if password.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "Password cannot be empty",
        ));
    }

    let repeat = prompt_password(p)?;

    if password != repeat {
        return Err(Error::new(ErrorKind::InvalidInput, "Passwords don't match"));
    }

    Ok(password)
}

pub fn init(storage_path: &StoragePath) -> Result<Option<String>> {
    if std::fs::exists(storage_path)? {
        let msg = format!("Current password for {}: ", colors::path(storage_path));
        let old_master = prompt_password(msg)?;
        // Validate the old password before asking for the new one twice, so a wrong
        // password doesn't make the user retype the new password for nothing.
        {
            let _lock = lock_storage_shared(storage_path)?;
            Storage::open(
                OpenOptions::new().read(true).open(storage_path.as_ref())?,
                &old_master,
            )?;
        }
        let msg = format!("New password for {}: ", colors::path(storage_path));
        let new_master = get_master_password(&msg, "Repeat new password: ")?;
        let _lock = lock_storage(storage_path)?;

        let target = real_storage_path(storage_path.as_ref())?;
        let old_file = OpenOptions::new().read(true).open(&target)?;
        let mut old = Storage::open(old_file, &old_master)?;
        let mut tmp: PathBuf = target.clone();
        tmp.as_mut_os_string().push(".new");
        // Never delete a pre-existing `.new`: it may be someone else's file. A stale
        // temp from a crash must be removed by hand.
        let new_file = create_private_new(&tmp)?;
        let result = (|| {
            let mut new = Storage::init(new_file, &new_master)?;
            copy_all(&mut old, &mut new)
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        drop(old);
        // shortcut: only the named hard link is replaced, upgrade if that matters
        if let Err(e) = std::fs::rename(&tmp, &target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        sync_parent_directory(&target)?;
        Ok(Some(format!(
            "Master password changed for {}",
            colors::path(storage_path)
        )))
    } else {
        let (_, message) = create_new(storage_path)?;
        Ok(message)
    }
}

/// Prompts for a master password and creates a new storage, returning the
/// password so an interactive session can continue without asking again.
pub fn create_new(storage_path: &StoragePath) -> Result<(Password, Option<String>)> {
    let msg = format!(
        "Password for new storage at {}: ",
        colors::path(storage_path)
    );
    let master = get_master_password(&msg, "Repeat password: ")?;
    let _lock = lock_storage(storage_path)?;
    // Another process may have created the storage while we prompted.
    if std::fs::exists(storage_path.as_ref())? {
        return Err(Error::new(
            ErrorKind::AlreadyExists,
            format!("{} already exists", colors::path(storage_path)),
        ));
    }
    let file = create_private_new(storage_path.as_ref())?;
    let storage = Storage::init(file, &master);
    if let Err(e) = storage {
        let _ = std::fs::remove_file(storage_path.as_ref());
        return Err(e);
    }
    let _storage = storage?;
    sync_parent_directory(storage_path.as_ref())?;
    Ok((
        master,
        Some(format!(
            "New storage initialized at {}",
            colors::path(storage_path)
        )),
    ))
}
