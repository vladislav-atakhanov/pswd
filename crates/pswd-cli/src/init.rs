use std::{
    fs::{File, OpenOptions},
    io::{Error, Result},
    path::PathBuf,
};

use pswd_core::{Password, Storage};

use crate::{
    colors,
    utils::{StoragePath, prompt_password},
};

fn get_master_password(master: Option<Password>, r: &str, p: &str) -> Result<Password> {
    if let Some(password) = master
        && !password.is_empty()
    {
        return Ok(password);
    }

    let password = prompt_password(r)?;

    if password.is_empty() {
        return Err(Error::other("Password cannot be empty"));
    }

    let repeat = prompt_password(p)?;

    if password != repeat {
        return Err(Error::other("Passwords don't match"));
    }

    Ok(password)
}

pub fn init(storage_path: &StoragePath, new_master: Option<Password>) -> Result<()> {
    if std::fs::exists(storage_path)? {
        let msg = format!("Current password for {}: ", colors::path(storage_path));
        let old_master = prompt_password(msg)?;
        let old_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(storage_path.as_ref())?;
        let mut old = Storage::open(old_file, &old_master)?;
        let msg = format!("New password for {}: ", colors::path(storage_path));
        let new_master = get_master_password(new_master, &msg, "Repeat new password: ")?;

        let mut tmp: PathBuf = storage_path.as_ref().to_owned();
        tmp.as_mut_os_string().push(".new");
        let mut new = Storage::init(File::create_new(&tmp)?, &new_master)?;
        if let Err(e) = old
            .search("")?
            .into_iter()
            .try_for_each(|(name, modified_at)| {
                let name = name.as_str();
                let mut content = old.read(name)?;
                new.insert(name, &mut content, modified_at)?;
                println!("{} reencrypted", colors::password(name));
                Ok(())
            })
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, storage_path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    } else {
        let msg = format!(
            "Password for new storage at {}: ",
            colors::path(storage_path)
        );
        let master = get_master_password(new_master, &msg, "Repeat password: ")?;
        let _storage = Storage::init(File::create_new(storage_path.as_ref())?, &master)?;
        println!("New storage initialized at {}", colors::path(storage_path))
    };
    Ok(())
}
