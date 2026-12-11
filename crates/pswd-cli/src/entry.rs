use std::{
    fs::File,
    io::{BufRead, Error, ErrorKind, Read, Result},
    num::NonZeroUsize,
    time::{SystemTime, UNIX_EPOCH},
};

use pswd_core::{PassName, Password, Storage};

use crate::{
    clipboard, colors,
    editing::{read_insert_content, trim_line_ending},
    generate, string_array,
    ui::{already_exists, confirm_display},
    utils::{
        StoragePath, display_name, lock_storage, lock_storage_shared, open, open_write,
        storage_name,
    },
};

pub(crate) fn show_entry(
    path: &StoragePath,
    master: &Password,
    timeout: u64,
    name: &str,
    clip: Option<NonZeroUsize>,
    yes: bool,
) -> Result<Option<String>> {
    if clip.is_none() && !yes && !confirm_display(display_name(name))? {
        return Ok(None);
    }

    let _lock = lock_storage_shared(path)?;
    let mut storage = open(path, master)?;
    display_entry(&mut storage, name, clip, timeout)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn generate_entry(
    path: &StoragePath,
    master: &Password,
    timeout: u64,
    name: &str,
    length: NonZeroUsize,
    no_symbols: bool,
    clip: bool,
    force: bool,
    yes: bool,
) -> Result<Option<String>> {
    // Declining only suppresses printing; the password is still generated and stored.
    let show = clip || yes || confirm_display(display_name(name))?;
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, master)?;
    let exists = storage.exists(name)?;
    if !force && exists {
        return already_exists(display_name(name));
    }
    let password = generate::generate_password(length, true, !no_symbols)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?;
    if exists {
        storage.replace_first_line(name, &password, now)?;
    } else {
        let mut content = password.clone();
        content.push('\n');
        storage.insert(name, &mut content.as_bytes(), now)?;
    }
    if clip {
        Ok(Some(clipboard::copy(
            display_name(name),
            &password,
            timeout,
        )?))
    } else {
        if show {
            Ok(Some(format!(
                "The generated password for {} is: {}",
                colors::password(display_name(name)),
                colors::data(&password)
            )))
        } else {
            Ok(Some(format!(
                "The generated password for {} was saved.",
                colors::password(display_name(name))
            )))
        }
    }
}

pub(crate) fn import_entries(
    storage: &mut Storage<File>,
    reader: impl Read,
    force: bool,
) -> Result<Vec<String>> {
    let mut decoder = string_array::decode(reader);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?;
    let mut skipped = Vec::new();
    let mut name = Vec::new();

    loop {
        if decoder
            .next_with(|item| {
                name.clear();
                item.read_to_end(&mut name)?;
                Ok(())
            })?
            .is_none()
        {
            break;
        }

        let entry = storage_name(
            std::str::from_utf8(&name).map_err(|e| Error::new(ErrorKind::InvalidData, e))?,
        );
        let skip = !force && storage.exists(&entry)?;

        let Some(()) = decoder.next_with(|content| {
            if skip {
                Ok(())
            } else {
                storage.insert(&entry, content, now)
            }
        })?
        else {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "odd number of items to import",
            ));
        };

        if skip {
            skipped.push(display_name(&entry).to_owned());
        }
    }
    Ok(skipped)
}

pub(crate) fn insert_entry(
    path: &StoragePath,
    master: &Password,
    name: &str,
    multiline: bool,
    force: bool,
) -> Result<()> {
    let content = read_insert_content(display_name(name), multiline)?;
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, master)?;
    if !force && storage.exists(name)? {
        return already_exists(display_name(name));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?;
    storage.insert(name, &mut content.as_bytes(), now)?;
    Ok(())
}

pub(crate) fn rename_entry(
    path: &StoragePath,
    master: &Password,
    old: &str,
    new: &str,
    force: bool,
) -> Result<()> {
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, master)?;
    if !force && PassName::new(new) != PassName::new(old) && storage.exists(new)? {
        return Err(Error::new(
            ErrorKind::AlreadyExists,
            format!("{} already exists", display_name(new)),
        ));
    }
    storage.rename(old, new)?;
    Ok(())
}

pub(crate) fn remove_entry(
    path: &StoragePath,
    master: &Password,
    name: &str,
    force: bool,
) -> Result<()> {
    let _lock = lock_storage(path)?;
    let mut storage = open_write(path, master)?;
    storage.remove(name).or_else(|e| {
        if force && e.kind() == ErrorKind::NotFound {
            Ok(())
        } else {
            Err(e)
        }
    })?;
    Ok(())
}

pub(crate) fn display_entry(
    storage: &mut Storage<File>,
    name: &str,
    clip: Option<NonZeroUsize>,
    timeout: u64,
) -> Result<Option<String>> {
    let mut reader = storage.read(name)?;
    if let Some(line) = clip {
        let mut content = Password::default();
        for _ in 0..line.get() {
            content.clear();
            if reader.read_line(&mut content)? == 0 {
                return Err(Error::new(ErrorKind::UnexpectedEof, "File too small"));
            }
        }
        trim_line_ending(&mut content);
        Ok(Some(clipboard::copy(
            display_name(name),
            &content,
            timeout,
        )?))
    } else {
        let mut content = Password::default();
        reader.read_to_string(&mut content)?;
        // Trim before coloring: the ANSI prefix/suffix would defeat a later trim.
        Ok(Some(colors::data(content.trim()).to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::test_util::*;

    #[test]
    fn import_skips_existing_unless_forced() {
        let path = temp_path("import");
        let mut storage = make_storage(&path, b"old");

        let skipped =
            import_entries(&mut storage, &b"4:test:3:old:3:new:6:secret"[..], false).unwrap();
        assert_eq!(skipped, vec!["test"]);
        assert_eq!(read_entry(&mut storage, "test.txt"), b"old".to_vec());
        assert_eq!(read_entry(&mut storage, "new.txt"), b"secret".to_vec());

        let skipped = import_entries(&mut storage, &b"4:test:7:updated"[..], true).unwrap();
        assert!(skipped.is_empty());
        assert_eq!(read_entry(&mut storage, "test.txt"), b"updated".to_vec());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn display_entry_returns_trimmed_content_for_non_clip_show() {
        let vault = temp_path("display.pswd");
        let mut storage = make_storage(&vault, b"  original  \n");
        let message = display_entry(&mut storage, "test.txt", None, 0).unwrap();
        assert_eq!(message, Some(colors::data("original").to_string()));
        let _ = fs::remove_file(&vault);
    }
}
