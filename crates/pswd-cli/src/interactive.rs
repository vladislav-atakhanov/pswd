use std::{
    fs,
    io::{self, Error, ErrorKind, IsTerminal, Result, Write},
    num::NonZeroUsize,
    time::{SystemTime, UNIX_EPOCH},
};

use pswd_core::Password;

use crate::{
    colors, compact,
    editing::edit_entry,
    entry::{generate_entry, insert_entry, remove_entry, rename_entry, show_entry},
    fzf, init,
    ui::{confirm, entry_candidates, list_entries, percent, storage_usage, strip_age},
    utils::{
        StoragePath, display_name, lock_storage, lock_storage_shared, open, open_write,
        storage_name, storage_password,
    },
};

const ACTION_COPY: &str = "Copy first line";
const ACTION_SHOW: &str = "Show password";
const ACTION_EDIT: &str = "Edit in $EDITOR";
const ACTION_CREATE: &str = "Create in $EDITOR";
const ACTION_GENERATE: &str = "Generate new password";
const ACTION_GENERATE_COPY: &str = "Generate and copy";
const ACTION_INSERT: &str = "Insert password";
const ACTION_RENAME: &str = "Rename";
const ACTION_REMOVE: &str = "Remove";
const ACTION_CANCEL: &str = "Cancel";

pub(crate) fn actions_for(exists: bool) -> Vec<String> {
    if exists {
        vec![
            ACTION_COPY.to_owned(),
            ACTION_SHOW.to_owned(),
            ACTION_EDIT.to_owned(),
            ACTION_GENERATE.to_owned(),
            ACTION_RENAME.to_owned(),
            ACTION_REMOVE.to_owned(),
            ACTION_CANCEL.to_owned(),
        ]
    } else {
        vec![
            ACTION_GENERATE_COPY.to_owned(),
            ACTION_CREATE.to_owned(),
            ACTION_INSERT.to_owned(),
            ACTION_CANCEL.to_owned(),
        ]
    }
}

const BANNER: &str = r#"                              '||
... ...   .... ... ... ...  .. ||
 ||'  || ||. '  ||  ||  | .'  '||
 ||    | . '|..  ||| |||  |.   ||
 ||...'  |'..|'   |   |   '|..'||.
 ||
''''"#;

const STORAGE_COMPACT: &str = "Compact storage";
const STORAGE_CHANGE_MASTER: &str = "Change master password";
const STORAGE_RECOVER: &str = "Recover previous snapshot";
const STORAGE_LOCK: &str = "Lock storage";
const STORAGE_QUIT: &str = "Quit";

enum StorageOutcome {
    /// Stay unlocked with an optional footer message.
    Continue(Option<String>),
    /// Forget the master password and ask for it again, with an optional footer message.
    Lock(Option<String>),
    /// Leave interactive mode.
    Quit,
}

fn storage_actions(path: &StoragePath, master: &Password) -> Result<StorageOutcome> {
    let actions = [
        STORAGE_COMPACT,
        STORAGE_CHANGE_MASTER,
        STORAGE_RECOVER,
        STORAGE_LOCK,
        STORAGE_QUIT,
        ACTION_CANCEL,
    ]
    .map(str::to_owned);
    let Some(choice) = fzf::pick(&actions, Some("Storage: "))? else {
        return Ok(StorageOutcome::Continue(None));
    };
    match choice.as_str() {
        STORAGE_COMPACT => {
            let _lock = lock_storage(path)?;
            let message = compact::compact_with(path, master)?;
            Ok(StorageOutcome::Continue(Some(message)))
        }
        STORAGE_CHANGE_MASTER => loop {
            match init::init(path) {
                Ok(Some(message)) => break Ok(StorageOutcome::Lock(Some(message))),
                Ok(None) => break Ok(StorageOutcome::Lock(None)),
                Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::InvalidData) => {
                    eprintln!("{e}. Try again.");
                }
                Err(e) => break Err(e),
            }
        },
        STORAGE_RECOVER => {
            let _lock = lock_storage(path)?;
            let message = compact::recover_with(path, master)?;
            Ok(StorageOutcome::Lock(Some(message)))
        }
        STORAGE_LOCK => Ok(StorageOutcome::Lock(Some("Storage locked".to_owned()))),
        STORAGE_QUIT => Ok(StorageOutcome::Quit),
        _ => Ok(StorageOutcome::Continue(None)),
    }
}

/// Prompts until the password opens the storage, so a typo does not end an
/// interactive session. Other failures (missing file, I/O) are returned.
pub(crate) fn unlock_with(
    path: &StoragePath,
    mut prompt: impl FnMut() -> Result<Password>,
) -> Result<Password> {
    loop {
        let master = prompt()?;
        let _lock = lock_storage_shared(path)?;
        match open(path, &master) {
            Ok(_) => return Ok(master),
            Err(e) if e.kind() == ErrorKind::InvalidData => {
                eprintln!("Wrong password, try again.");
            }
            Err(e) => return Err(e),
        }
    }
}

fn unlock(path: &StoragePath) -> Result<Password> {
    unlock_with(path, || storage_password(path))
}

pub(crate) fn interactive(path: &StoragePath, timeout: u64) -> Result<()> {
    if !io::stdin().is_terminal() {
        return Err(Error::other(
            "interactive mode requires a terminal; use a subcommand (e.g. `pswd show`)",
        ));
    }
    if io::stderr().is_terminal() {
        use colored::Colorize;
        eprintln!("{}", BANNER.cyan());
    }
    let path = if fs::exists(path.as_ref())? {
        path.clone()
    } else {
        let mut target = path.clone();
        eprint!("Storage path [{}]: ", colors::path(path));
        io::stderr().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let input = input.trim();
        if !input.is_empty() {
            target = input.parse().unwrap();
        }
        target
    };
    let (master, footer) = if fs::exists(path.as_ref())? {
        (unlock(&path)?, None)
    } else {
        loop {
            match init::create_new(&path) {
                Ok(created) => break created,
                Err(e) if e.kind() == ErrorKind::InvalidInput => {
                    eprintln!("{e}. Try again.");
                }
                Err(e) => return Err(e),
            }
        }
    };
    interactive_session(&path, timeout, master, footer)
}

/// Drops ANSI colors and trims surrounding whitespace: the interactive footer
/// is plain text, while one-shot output stays colored.
pub(crate) fn footer_text(message: &str) -> String {
    let mut plain = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain.trim().to_owned()
}

/// Transient fzf failures are reported in the footer; a missing fzf still
/// ends the session because nothing can be picked without it.
fn fzf_or_report<T>(result: Result<T>, footer: &mut Option<String>) -> Result<Option<T>> {
    Ok(match result {
        Ok(value) => Some(value),
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(e),
        Err(e) => {
            *footer = Some(footer_text(&format!("Error: {e}")));
            None
        }
    })
}

fn interactive_session(
    path: &StoragePath,
    timeout: u64,
    master: Password,
    footer: Option<String>,
) -> Result<()> {
    let mut master = Some(master);
    let mut footer = footer.map(|message| footer_text(&message));
    loop {
        if master.is_none() {
            master = Some(unlock(path)?);
        }
        let entries = list_entries(path, master.as_ref().unwrap())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(Error::other)?;
        let candidates = entry_candidates(&entries, now);
        let (garbage, file_size) = storage_usage(path, master.as_ref().unwrap())?;
        let Some(picked) = fzf_or_report(
            fzf::pick_or_new(
                &candidates,
                Some("Entry: "),
                percent(garbage, file_size),
                footer.as_deref(),
            ),
            &mut footer,
        )?
        else {
            continue;
        };
        let picked = match picked {
            fzf::Pick::Selected(selected) | fzf::Pick::New(selected) => selected,
            fzf::Pick::StorageActions => {
                // A failed storage action (e.g. a wrong password while changing
                // the master one) is reported without ending the session.
                match storage_actions(path, master.as_ref().unwrap()) {
                    Ok(StorageOutcome::Continue(message)) => {
                        footer = message.map(|message| footer_text(&message));
                    }
                    Ok(StorageOutcome::Lock(message)) => {
                        footer = message.map(|message| footer_text(&message));
                        master = None;
                    }
                    Ok(StorageOutcome::Quit) => return Ok(()),
                    Err(e) => footer = Some(footer_text(&format!("Error: {e}"))),
                }
                continue;
            }
            fzf::Pick::Lock => {
                footer = Some("Storage locked".to_owned());
                master = None;
                continue;
            }
            fzf::Pick::Cancelled => {
                if let Some(footer) = &footer {
                    eprintln!("{footer}");
                }
                return Ok(());
            }
        };
        let name = storage_name(strip_age(&picked));
        let exists = {
            let _lock = lock_storage_shared(path)?;
            let mut storage = open(path, master.as_ref().unwrap())?;
            storage.exists(&name)?
        };
        let Some(Some(choice)) = fzf_or_report(
            fzf::pick(
                &actions_for(exists),
                Some(&format!("{}: ", display_name(&name))),
            ),
            &mut footer,
        )?
        else {
            continue;
        };
        // Keeping the action in a closure means a single failure is reported
        // without ending the session.
        let result = (|| -> Result<Option<String>> {
            let master = master.as_ref().unwrap();
            match choice.as_str() {
                ACTION_COPY => show_entry(
                    path,
                    master,
                    timeout,
                    &name,
                    Some(NonZeroUsize::new(1).unwrap()),
                    false,
                ),
                ACTION_SHOW => show_entry(path, master, timeout, &name, None, true),
                ACTION_EDIT | ACTION_CREATE => {
                    let _lock = lock_storage(path)?;
                    let mut storage = open_write(path, master)?;
                    edit_entry(&mut storage, &name)
                }
                ACTION_GENERATE_COPY => generate_entry(
                    path,
                    master,
                    timeout,
                    &name,
                    NonZeroUsize::new(24).unwrap(),
                    false,
                    true,
                    true,
                    true,
                ),
                ACTION_GENERATE => {
                    if exists && !confirm(&format!("Replace password for {}", display_name(&name)))?
                    {
                        return Ok(None);
                    }
                    // force+yes: overwrite already confirmed (or new entry); copy to clipboard
                    generate_entry(
                        path,
                        master,
                        timeout,
                        &name,
                        NonZeroUsize::new(24).unwrap(),
                        false,
                        true,
                        true,
                        true,
                    )
                }
                ACTION_INSERT => insert_entry(path, master, &name, false, true)
                    .map(|()| Some(format!("{} inserted", display_name(&name)))),
                ACTION_RENAME => {
                    eprint!("New name for {}: ", display_name(&name));
                    io::stderr().flush()?;
                    let mut new_name = String::new();
                    io::stdin().read_line(&mut new_name)?;
                    let new_name = new_name.trim();
                    if new_name.is_empty() {
                        return Ok(None);
                    }
                    let new_name = storage_name(new_name);
                    rename_entry(path, master, &name, &new_name, false).map(|()| {
                        Some(format!(
                            "{} renamed to {}",
                            display_name(&name),
                            display_name(&new_name)
                        ))
                    })
                }
                ACTION_REMOVE => {
                    if !confirm(&format!("Remove {}", display_name(&name)))? {
                        return Ok(None);
                    }
                    remove_entry(path, master, &name, false)
                        .map(|()| Some(format!("{} removed", display_name(&name))))
                }
                _ => Ok(None),
            }
        })();
        match result {
            Ok(message) => footer = message.map(|message| footer_text(&message)),
            Err(e) => footer = Some(footer_text(&format!("Error: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::test_util::*;

    #[test]
    fn unlock_retries_wrong_password_until_it_opens() {
        let vault = temp_path("unlock.pswd");
        make_storage(&vault, b"x");
        let path: StoragePath = vault.to_string_lossy().parse().unwrap();
        let passwords = ["wrong", "master"];
        let mut attempts = 0;
        let master = unlock_with(&path, || {
            let value = passwords.get(attempts).expect("prompted too many times");
            attempts += 1;
            Ok(Password::from((*value).to_owned()))
        })
        .unwrap();
        assert_eq!(master.as_str(), "master");
        assert_eq!(attempts, 2);
        let _ = fs::remove_file(PathBuf::from(format!("{}.lock", vault.display())));
        let _ = fs::remove_file(&vault);
    }

    #[test]
    fn actions_for_existing_offers_copy_first_and_destructive_actions() {
        let actions = actions_for(true);
        assert_eq!(actions.first().map(String::as_str), Some("Copy first line"));
        for expected in ["Show password", "Rename", "Remove", "Cancel"] {
            assert!(actions.iter().any(|a| a == expected), "missing {expected}");
        }
    }

    #[test]
    fn actions_for_new_offers_create_insert_generate_only() {
        let actions = actions_for(false);
        assert_eq!(
            actions.first().map(String::as_str),
            Some("Generate and copy")
        );
        for expected in ["Create in $EDITOR", "Insert password"] {
            assert!(actions.iter().any(|a| a == expected), "missing {expected}");
        }
        for unexpected in [
            "Copy first line",
            "Show password",
            "Remove",
            "Generate new password",
        ] {
            assert!(
                !actions.iter().any(|a| a == unexpected),
                "unexpected {unexpected}"
            );
        }
    }

    #[test]
    fn footer_text_strips_colors_and_trims_only_the_ends() {
        assert_eq!(
            footer_text("\x1b[32m  hello world \n\n hello  \x1b[0m\n"),
            "hello world \n\n hello"
        );
        assert_eq!(footer_text("\x1b[32m\x1b[0m"), "");
    }
}
