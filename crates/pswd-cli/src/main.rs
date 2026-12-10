mod args;
mod clipboard;
mod colors;
mod compact;
mod fzf;
mod generate;
mod init;
mod string_array;
mod utils;

use std::{
    fs::{self, File},
    io::{self, BufRead, Error, ErrorKind, IsTerminal, Read, Result, Write},
    num::NonZeroUsize,
    path::PathBuf,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use args::PswdArgs;
use clap::Parser;
use pswd_core::{PassName, Password, Storage};
use utils::{
    StoragePath, create_private_new, display_name, is_storage_name, lock_storage,
    lock_storage_shared, open, open_write, require_storage, storage_name, storage_password,
};

fn main() {
    // Windows consoles only interpret ANSI color codes with virtual terminal
    // processing enabled; `colored` does not enable it on its own.
    #[cfg(windows)]
    colored::control::set_virtual_terminal(true).ok();
    if let Err(e) = run() {
        eprintln!("Error: {e}");
        std::process::exit(1)
    }
}

fn run() -> Result<()> {
    let args = PswdArgs::parse();
    use args::Commands::*;
    let Some(command) = args.command else {
        return interactive(&args.path, args.timeout);
    };
    // `init` may create the storage and `clear-clipboard` only touches the clipboard.
    if !matches!(&command, Init { .. } | ClearClipboard { .. }) {
        let path = match &command {
            Compact { storage } | Recover { storage } => storage.as_ref().unwrap_or(&args.path),
            _ => &args.path,
        };
        require_storage(path)?;
    }
    match command {
        Init { storage } => {
            if let Some(message) = init::init(&storage.unwrap_or(args.path))? {
                println!("{message}");
            }
            Ok(())
        }
        Compact { storage } => compact::compact(&storage.unwrap_or(args.path)),
        Recover { storage } => {
            if let Some(message) = compact::recover(&storage.unwrap_or(args.path))? {
                println!("{message}");
            }
            Ok(())
        }
        List { target } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let target = target.unwrap_or_default();
            let mut count = 0;
            for entry in storage.search_iter(&target)? {
                let (name, _) = entry?;
                if !is_storage_name(name.as_str()) {
                    continue;
                }
                println!("{}", display_name(name.as_str()));
                count += 1;
            }
            if count > 0 {
                return Ok(());
            }
            Err(missing_entry(&target))
        }
        Move { old, new, force } => {
            let old = storage_name(&old);
            let new = storage_name(&new);
            let master = storage_password(&args.path)?;
            rename_entry(&args.path, &master, &old, &new, force)
        }
        Remove { name, force } => {
            let name = storage_name(&name);
            let master = storage_password(&args.path)?;
            remove_entry(&args.path, &master, &name, force)
        }
        Show { name, clip, yes } => {
            let master = storage_password(&args.path)?;
            let name = storage_name(&name);
            if let Some(message) = show_entry(&args.path, &master, args.timeout, &name, clip, yes)?
            {
                println!("{message}");
            }
            Ok(())
        }
        Generate {
            name,
            length,
            no_symbols,
            clip,
            force,
            yes,
        } => {
            let name = storage_name(&name);
            let master = storage_password(&args.path)?;
            if let Some(message) = generate_entry(
                &args.path,
                &master,
                args.timeout,
                &name,
                length,
                no_symbols,
                clip,
                force,
                yes,
            )? {
                println!("{message}");
            }
            Ok(())
        }
        Insert {
            name,
            multiline,
            force,
        } => {
            let name = storage_name(&name);
            let master = storage_password(&args.path)?;
            insert_entry(&args.path, &master, &name, multiline, force)
        }

        Edit { name } => {
            let master = storage_password(&args.path)?;
            let name = storage_name(&name);
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            if let Some(message) = edit_entry(&mut storage, &name)? {
                eprintln!("{message}");
            }
            Ok(())
        }
        Info => {
            let master = storage_password(&args.path)?;
            storage_info(&args.path, &master)
        }
        ClearClipboard { time } => clipboard::clear(time),
        Import { file, force } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            let skipped = match file {
                Some(path) => import_entries(&mut storage, File::open(path)?, force)?,
                None => {
                    let stdin = io::stdin();
                    import_entries(&mut storage, stdin.lock(), force)?
                }
            };
            for name in skipped {
                println!("Skipped {}", colors::data(&name));
            }
            Ok(())
        }
    }
}

fn storage_usage(path: &StoragePath, master: &Password) -> Result<(u64, u64)> {
    let _lock = lock_storage_shared(path)?;
    let mut storage = open(path, master)?;
    let file_size = std::fs::metadata(path.as_ref())?.len();
    let garbage = file_size.saturating_sub(storage.live_bytes()?);
    Ok((garbage, file_size))
}

fn percent(part: u64, total: u64) -> u64 {
    if total == 0 {
        0
    } else {
        (part as u128 * 100 / total as u128) as u64
    }
}

fn storage_info(path: &StoragePath, master: &Password) -> Result<()> {
    let (garbage, file_size) = storage_usage(path, master)?;
    println!(
        "Garbage: {garbage} / {file_size} ({}%)",
        percent(garbage, file_size)
    );
    Ok(())
}

fn list_entries(path: &StoragePath, master: &Password) -> Result<Vec<(String, Duration)>> {
    let _lock = lock_storage_shared(path)?;
    let mut storage = open(path, master)?;
    let mut entries: Vec<_> = storage
        .search("")?
        .into_iter()
        .filter(|(name, _)| is_storage_name(name.as_str()))
        .map(|(name, modified)| (display_name(name.as_str()).to_owned(), modified))
        .collect();
    // Oldest first, so the most likely forgotten entries surface at the top.
    entries.sort_by_key(|(_, modified)| *modified);
    Ok(entries)
}

fn format_age(age: Duration) -> String {
    let secs = age.as_secs();
    if secs >= 86_400 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3_600 {
        format!("{}h", secs / 3_600)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn strip_age(value: &str) -> &str {
    value
        .rsplit_once('\t')
        .map_or(value, |(name, _)| name.trim_end())
}

/// Formats entries as aligned fzf rows: the name column is padded to the
/// longest name and the age column is right-aligned, so ages line up.
fn entry_candidates(entries: &[(String, Duration)], now: Duration) -> Vec<String> {
    let name_width = entries
        .iter()
        .map(|(name, _)| name.chars().count())
        .max()
        .unwrap_or(0);
    let ages: Vec<_> = entries
        .iter()
        .map(|(_, modified)| format_age(now.saturating_sub(*modified)))
        .collect();
    let age_width = ages.iter().map(String::len).max().unwrap_or(0);
    entries
        .iter()
        .zip(ages)
        .map(|((name, _), age)| format!("{name:<name_width$}\t{age:>age_width$}"))
        .collect()
}

fn show_entry(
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
fn generate_entry(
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

fn import_entries(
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

fn insert_entry(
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

fn rename_entry(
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

fn remove_entry(path: &StoragePath, master: &Password, name: &str, force: bool) -> Result<()> {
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

fn actions_for(exists: bool) -> Vec<String> {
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
            Ok(StorageOutcome::Continue(message))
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
            Ok(StorageOutcome::Lock(message))
        }
        STORAGE_LOCK => Ok(StorageOutcome::Lock(Some("Storage locked".to_owned()))),
        STORAGE_QUIT => Ok(StorageOutcome::Quit),
        _ => Ok(StorageOutcome::Continue(None)),
    }
}

/// Prompts until the password opens the storage, so a typo does not end an
/// interactive session. Other failures (missing file, I/O) are returned.
fn unlock_with(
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

fn interactive(path: &StoragePath, timeout: u64) -> Result<()> {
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
fn footer_text(message: &str) -> String {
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

fn display_entry(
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

fn confirm(prompt: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        return Err(Error::other("Refusing to confirm without a terminal"));
    }

    eprint!("{prompt}? [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
}

fn confirm_display(name: &str) -> Result<bool> {
    confirm(&format!("Display password for {name} on screen"))
}

fn missing_entry(target: &str) -> Error {
    if target.is_empty() {
        Error::other("Storage is empty")
    } else {
        Error::other(format!("{:?} not found", display_name(target)))
    }
}

fn already_exists<T>(name: &str) -> Result<T> {
    Err(Error::new(
        ErrorKind::AlreadyExists,
        format!("{} already exists", name),
    ))
}

/// Removes the temporary editor file when it goes out of scope, so no
/// plaintext lingers in /tmp after the edit finishes (or fails).
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn resolve_editor(
    visual: Option<std::ffi::OsString>,
    editor: Option<std::ffi::OsString>,
    default_editor: Option<&str>,
) -> Option<String> {
    for candidate in [
        visual.map(|s| s.to_string_lossy().into_owned()),
        editor.map(|s| s.to_string_lossy().into_owned()),
        default_editor.map(str::to_owned),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

/// Opens an entry in `$EDITOR` and replaces its contents with the result,
/// creating the entry if it does not exist yet. Exits without changes if the
/// editor aborts or writes nothing new.
fn edit_entry(storage: &mut Storage<File>, name: &str) -> Result<Option<String>> {
    let (content, existed) = match storage.read(name) {
        Ok(mut current) => {
            let mut content = Vec::new();
            current.read_to_end(&mut content)?;
            (content, true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (Vec::new(), false),
        Err(e) => return Err(e),
    };

    let editor = resolve_editor(
        std::env::var_os("VISUAL"),
        std::env::var_os("EDITOR"),
        #[cfg(windows)]
        Some("notepad.exe"),
        #[cfg(not(windows))]
        None,
    )
    .ok_or_else(|| {
        Error::new(
            ErrorKind::NotFound,
            "`VISUAL` or `EDITOR` environment variable is not set",
        )
    })?;
    let mut parts = editor.split_whitespace();
    let editor_cmd = parts.next().expect("resolve_editor guarantees non-empty");

    let safe_name: String = name
        .chars()
        .map(|c| if c == '/' || c == '\\' { '_' } else { c })
        .collect();
    let temp_path =
        std::env::temp_dir().join(format!(".pswd-edit-{}-{}", std::process::id(), safe_name));
    let _temp = TempFile(temp_path.clone());

    {
        let mut file = create_private_new(&temp_path)?;
        file.write_all(&content)?;
    }

    let mut command = Command::new(editor_cmd);
    for arg in parts {
        command.arg(arg);
    }
    command.arg(&temp_path);

    let status = command
        .status()
        .map_err(|e| Error::other(format!("failed to run editor: {e}")))?;
    if !status.success() {
        return Err(Error::other(
            "editor exited with non-zero status; changes discarded",
        ));
    }

    let mut new_content = Vec::new();
    File::open(&temp_path)?.read_to_end(&mut new_content)?;

    if new_content == content {
        return Ok(Some(format!("{} unchanged", display_name(name)))); // no changes: keep storage untouched
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?;
    storage.insert(name, &mut new_content.as_slice(), now)?;
    if existed {
        Ok(Some(format!("{} updated", display_name(name))))
    } else {
        Ok(Some(format!("{} created", display_name(name))))
    }
}

fn trim_line_ending(line: &mut Password) {
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
}

fn read_insert_content(name: &str, multiline: bool) -> Result<Password> {
    let stdin = io::stdin();

    if multiline {
        if stdin.is_terminal() {
            println!("Enter contents of {name} and press Ctrl+D when finished:");
            println!();
        }
        let mut content = Password::default();
        stdin.lock().read_to_string(&mut content)?;
        return Ok(content);
    }

    if stdin.is_terminal() {
        return rpassword::prompt_password(format!("Enter password for {name}: "))
            .map(Password::from);
    }

    let mut content = Password::default();
    stdin.lock().read_line(&mut content)?;
    trim_line_ending(&mut content);
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pswd_core::KdfParameters;
    use std::path::PathBuf;

    const TEST_KDF: KdfParameters = KdfParameters {
        memory_cost: 8,
        time_cost: 1,
        parallelism: 1,
    };

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pswd-edit-test-{}-{}", std::process::id(), name))
    }

    fn temp_editor_script(script: &str, unique: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pswd-edit-editor-{}-{}",
            std::process::id(),
            unique
        ));
        let _ = fs::remove_file(&path);
        fs::write(&path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    fn make_storage(path: &PathBuf, content: &[u8]) -> Storage<File> {
        let _ = fs::remove_file(path);
        let mut storage =
            Storage::init_with_kdf_parameters(File::create_new(path).unwrap(), "master", TEST_KDF)
                .unwrap();
        storage
            .insert(
                "test.txt",
                &mut content.to_vec().as_slice(),
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap(),
            )
            .unwrap();
        storage
    }

    fn read_entry(storage: &mut Storage<File>, name: &str) -> Vec<u8> {
        let mut reader = storage.read(name).unwrap();
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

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
    fn percent_handles_empty_storage_and_rounds_down() {
        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(0, 100), 0);
        assert_eq!(percent(1, 2), 50);
        assert_eq!(percent(1, 3), 33);
        assert_eq!(percent(100, 100), 100);
    }

    #[test]
    fn format_age_uses_only_the_largest_unit() {
        let age = |secs| format_age(Duration::from_secs(secs));
        assert_eq!(age(59), "59s");
        assert_eq!(age(60), "1m");
        assert_eq!(age(59 * 60), "59m");
        assert_eq!(age(60 * 60), "1h");
        assert_eq!(age(23 * 3_600), "23h");
        assert_eq!(age(24 * 3_600), "1d");
        assert_eq!(age(100 * 86_400), "100d");
        assert_eq!(age(400 * 86_400), "400d");
    }

    #[test]
    fn strip_age_drops_the_last_tab_field_and_name_padding() {
        assert_eq!(strip_age("mail  \t2h"), "mail");
        assert_eq!(strip_age("newname"), "newname");
        // Names may contain tabs; only the age suffix after the LAST tab is dropped.
        assert_eq!(strip_age("a\tb\t5m"), "a\tb");
    }

    #[test]
    fn entry_candidates_align_names_and_ages() {
        let now = Duration::from_secs(100 * 86_400 + 2 * 3_600);
        let entries = [
            ("backup".to_owned(), now - Duration::from_secs(2 * 3_600)),
            ("mail".to_owned(), now - Duration::from_secs(100 * 86_400)),
        ];
        assert_eq!(
            entry_candidates(&entries, now),
            ["backup\t  2h", "mail  \t100d"]
        );
    }

    #[test]
    fn resolve_editor_prefers_visual_then_editor_then_default() {
        let some = |s: &str| Some(std::ffi::OsString::from(s));

        // VISUAL beats EDITOR.
        assert_eq!(
            resolve_editor(some("visual"), some("editor"), None),
            Some("visual".to_string())
        );
        // Whitespace-only VISUAL falls through to EDITOR.
        assert_eq!(
            resolve_editor(some("  \t "), some("editor"), None),
            Some("editor".to_string())
        );
        // Empty EDITOR falls through to the default.
        assert_eq!(
            resolve_editor(None, some(""), Some("notepad.exe")),
            Some("notepad.exe".to_string())
        );
        // Both empty and no default: no editor.
        assert_eq!(resolve_editor(some(""), some("  "), None), None);
        // Both empty with a default: the default.
        assert_eq!(
            resolve_editor(some("  "), some(""), Some("notepad.exe")),
            Some("notepad.exe".to_string())
        );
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

    #[test]
    fn display_entry_returns_trimmed_content_for_non_clip_show() {
        let vault = temp_path("display.pswd");
        let mut storage = make_storage(&vault, b"  original  \n");
        let message = display_entry(&mut storage, "test.txt", None, 0).unwrap();
        assert_eq!(message, Some("original".to_owned()));
        let _ = fs::remove_file(&vault);
    }

    #[test]
    fn edit_entry_saves_changes_and_skips_noops_and_aborts() {
        unsafe { std::env::remove_var("VISUAL") };
        let vault = temp_path("vault.pswd");
        let editor_ok = temp_editor_script("#!/bin/sh\nprintf 'changed\\n' > \"$1\"\n", "ok.sh");
        let editor_noop = temp_editor_script("#!/bin/sh\nexit 0\n", "noop.sh");
        let editor_fail = temp_editor_script(
            "#!/bin/sh\nprintf 'changed\\n' > \"$1\"\nexit 1\n",
            "fail.sh",
        );

        let mut storage = make_storage(&vault, b"original\n");

        // Editor rewrites the file: changes are saved.
        unsafe { std::env::set_var("EDITOR", &editor_ok) };
        let message = edit_entry(&mut storage, "test.txt").unwrap();
        assert_eq!(message, Some("test updated".to_owned()));
        assert_eq!(read_entry(&mut storage, "test.txt"), b"changed\n");

        // Editor leaves the file alone: no-op, entry still valid.
        unsafe { std::env::set_var("EDITOR", &editor_noop) };
        let message = edit_entry(&mut storage, "test.txt").unwrap();
        assert_eq!(message, Some("test unchanged".to_owned()));
        assert_eq!(read_entry(&mut storage, "test.txt"), b"changed\n");

        // Editor aborts: error, and the entry is untouched.
        unsafe { std::env::set_var("EDITOR", &editor_fail) };
        assert!(edit_entry(&mut storage, "test.txt").is_err());
        assert_eq!(read_entry(&mut storage, "test.txt"), b"changed\n");

        // Missing entry with content written by the editor: created.
        unsafe { std::env::set_var("EDITOR", &editor_ok) };
        let message = edit_entry(&mut storage, "brand-new.txt").unwrap();
        assert_eq!(message, Some("brand-new created".to_owned()));
        assert!(storage.exists("brand-new.txt").unwrap());
        assert_eq!(read_entry(&mut storage, "brand-new.txt"), b"changed\n");

        // Missing entry left empty by the editor: nothing created.
        unsafe { std::env::set_var("EDITOR", &editor_noop) };
        let message = edit_entry(&mut storage, "never-created.txt").unwrap();
        assert_eq!(message, Some("never-created unchanged".to_owned()));
        assert!(!storage.exists("never-created.txt").unwrap());

        let _ = fs::remove_file(&vault);
        let _ = fs::remove_file(&editor_ok);
        let _ = fs::remove_file(&editor_noop);
        let _ = fs::remove_file(&editor_fail);
    }
}
