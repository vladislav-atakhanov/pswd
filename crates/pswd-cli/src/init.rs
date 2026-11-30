use pswd_cli::StoragePath;
use pswd_core::Storage;

fn get_master_password(master: Option<&str>, r: &str, p: &str) -> Result<String, String> {
    if let Some(password) = master {
        if !password.is_empty() {
            return Ok(password.into());
        }
    }

    let password = rpassword::prompt_password(r).map_err(|e| e.to_string())?;

    if password.is_empty() {
        return Err("Password cannot be empty".into());
    }

    let repeat = rpassword::prompt_password(p).map_err(|e| e.to_string())?;

    if password != repeat {
        return Err("Passwords don't match".into());
    }

    Ok(password)
}

pub fn init(
    storage_path: &StoragePath,
    old_master: Option<&str>,
    new_master: Option<&str>,
) -> Result<(), String> {
    if std::fs::exists(storage_path).map_err(|e| e.to_string())? {
        let old = match old_master {
            Some(p) => p.into(),
            None => {
                let msg = format!("Current password for {}: ", storage_path);
                rpassword::prompt_password(msg).map_err(|e| e.to_string())?
            }
        };
        let mut storage = Storage::open(storage_path.as_ref(), &old).map_err(|e| e.to_string())?;
        let msg = format!("New password for {}: ", storage_path);
        let new = get_master_password(new_master.as_deref(), &msg, "Repeat new password: ")?;
        if new == old {
            println!("Passwords same")
        } else {
            storage
                .change_password(&new)
                .map_err(|_| "Failed to change password".to_owned())?
        }
    } else {
        let msg = format!("Password for new storage at {}: ", storage_path);
        let master = get_master_password(new_master.as_deref(), &msg, "Repeat password: ")?;
        let _storage = Storage::new(storage_path.as_ref(), &master).map_err(|e| e.to_string())?;
        println!("New storage initialized at {}", storage_path)
    };
    Ok(())
}
