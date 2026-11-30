use std::io::{Error, Result};

use pswd_cli::{StoragePath, prompt_password};
use pswd_core::{MasterPassword, Storage};

fn get_master_password(master: Option<MasterPassword>, r: &str, p: &str) -> Result<MasterPassword> {
    if let Some(password) = master {
        if !password.is_empty() {
            return Ok(password);
        }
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

pub fn init(storage_path: &StoragePath, new_master: Option<MasterPassword>) -> Result<()> {
    if std::fs::exists(storage_path)? {
        let msg = format!("Current password for {}: ", storage_path);
        let old_master = prompt_password(msg)?;
        let mut storage = Storage::open(storage_path.as_ref(), &old_master)?;
        let msg = format!("New password for {}: ", storage_path);
        let new_master = get_master_password(new_master, &msg, "Repeat new password: ")?;
        if new_master == old_master {
            println!("Passwords same")
        } else {
            storage.change_password(&new_master)?
        }
    } else {
        let msg = format!("Password for new storage at {}: ", storage_path);
        let master = get_master_password(new_master, &msg, "Repeat password: ")?;
        let _storage = Storage::new(storage_path.as_ref(), &master)?;
        println!("New storage initialized at {}", storage_path)
    };
    Ok(())
}
