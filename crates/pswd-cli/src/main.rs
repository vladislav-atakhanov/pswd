mod args;
mod clipboard;
mod colors;
mod compact;
mod fzf;
mod generate;
mod init;
mod utils;

use std::{
    fs::File,
    io::{self, BufRead, BufReader, Cursor, Error, ErrorKind, IsTerminal, Read, Result, Write},
    num::NonZeroUsize,
    time::{SystemTime, UNIX_EPOCH},
};

use args::PswdArgs;
use clap::Parser;
use pswd_core::{PassName, Password, Storage};
use utils::{
    display_name, is_storage_name, lock_storage, lock_storage_shared, open, open_write,
    storage_name, storage_password,
};

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {e}");
        std::process::exit(1)
    }
}

fn run() -> Result<()> {
    let args = PswdArgs::parse();
    use args::Commands::*;
    match args.command {
        Init { storage } => init::init(&storage.unwrap_or(args.path)),
        Compact { storage } => compact::compact(&storage.unwrap_or(args.path)),
        Recover { storage } => compact::recover(&storage.unwrap_or(args.path)),
        List { target } => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let target = target.unwrap_or_default();
            let names: Vec<_> = storage
                .search(&target)?
                .into_iter()
                .filter(|(name, _)| is_storage_name(name.as_str()))
                .collect();
            let count = names.len();
            for (name, _) in &names {
                println!("{}", display_name(name.as_str()));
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
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            if !force
                && PassName::new(new.as_str()) != PassName::new(old.as_str())
                && storage.exists(&new)?
            {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    format!("{} already exists", display_name(&new)),
                ));
            }
            storage.rename(&old, &new)?;
            Ok(())
        }
        Remove { name, force } => {
            let name = storage_name(&name);
            let master = storage_password(&args.path)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            storage.remove(&name).or_else(|e| {
                if force && e.kind() == ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
            Ok(())
        }
        Show { name, clip, yes } => {
            let master = storage_password(&args.path)?;
            let name = if let Some(name) = name {
                storage_name(&name)
            } else {
                // Read candidates, then release the lock while fzf is interactive.
                let names: Vec<String> = {
                    let _lock = lock_storage_shared(&args.path)?;
                    let mut storage = open(&args.path, &master)?;
                    storage
                        .search("")?
                        .into_iter()
                        .map(|(name, _)| name)
                        .filter(|name| is_storage_name(name.as_str()))
                        .map(|name| display_name(name.as_str()).to_owned())
                        .collect()
                };
                if names.is_empty() {
                    return Err(missing_entry(""));
                }
                let Some(selected) = fzf::pick(&names)? else {
                    return Ok(());
                };
                storage_name(&selected)
            };

            if clip.is_none() && !yes && !confirm_display(display_name(&name))? {
                return Ok(());
            }

            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            display_entry(&mut storage, &name, clip, args.timeout)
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
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            let exists = storage.exists(&name)?;
            if !force && exists {
                return already_exists(display_name(&name));
            }
            if !clip && !yes && !confirm_display(display_name(&name))? {
                return Ok(());
            }
            let password = generate::generate_password(length, true, !no_symbols)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::other)?;
            if exists {
                let mut reader = replace_first_line(storage.read(&name)?, &password)?;
                storage.insert(&name, &mut reader, now)?;
            } else {
                let mut content = password.clone();
                content.push('\n');
                storage.insert(&name, &mut content.as_bytes(), now)?;
            }
            if clip {
                clipboard::copy(display_name(&name), &password, args.timeout)
            } else {
                println!(
                    "The generated password for {} is: {}",
                    colors::password(display_name(&name)),
                    colors::data(&password)
                );
                Ok(())
            }
        }
        Insert {
            name,
            multiline,
            force,
        } => {
            let name = storage_name(&name);
            let master = storage_password(&args.path)?;
            let content = read_insert_content(display_name(&name), multiline)?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            if !force && storage.exists(&name)? {
                return already_exists(display_name(&name));
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::other)?;
            storage.insert(&name, &mut content.as_bytes(), now)?;
            Ok(())
        }
        Info => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let file_size = std::fs::metadata(args.path.as_ref())?.len();
            let live = storage.live_bytes()?;
            let garbage = file_size - live;
            let percent = (garbage as u128 * 100 / file_size as u128) as u64;
            println!("Garbage: {garbage} / {file_size} ({percent}%)");
            Ok(())
        }
        ClearClipboard { time } => clipboard::clear(time),
    }
}

fn display_entry(
    storage: &mut Storage<File>,
    name: &str,
    clip: Option<NonZeroUsize>,
    timeout: u64,
) -> Result<()> {
    let reader = storage.read(name)?;
    if let Some(line) = clip {
        let mut buf_reader = BufReader::new(reader);
        let mut content = Password::default();
        for _ in 0..line.get() {
            content.clear();
            if buf_reader.read_line(&mut content)? == 0 {
                return Err(Error::new(ErrorKind::UnexpectedEof, "File too small"));
            }
        }
        trim_line_ending(&mut content);
        clipboard::copy(display_name(name), &content, timeout)
    } else {
        let mut stdout = io::stdout().lock();
        let mut reader = colors::data_from(reader);
        io::copy(&mut reader, &mut stdout)?;
        Ok(())
    }
}

fn confirm_display(name: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        return Err(Error::other(
            "Refusing to display a password without a terminal; use --yes to confirm",
        ));
    }

    eprint!("Display password for {name} on screen? [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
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

fn replace_first_line(reader: impl Read, new_first_line: &str) -> io::Result<impl Read> {
    let mut buf_reader = BufReader::new(reader);

    let mut discarded = Password::default();
    buf_reader.read_line(&mut discarded)?;

    let mut replacement = Password::from(new_first_line.to_string());
    if !new_first_line.ends_with('\n') {
        replacement.push('\n');
    }

    let new_reader = Cursor::new(replacement).chain(buf_reader);

    Ok(new_reader)
}
