use std::{fs::File, io};

use clap::Parser;

use crate::{
    args::PswdArgs,
    clipboard, colors, compact,
    editing::edit_entry,
    entry::{generate_entry, import_entries, insert_entry, remove_entry, rename_entry, show_entry},
    fs::{self, FsOutcome},
    init,
    interactive::interactive,
    ui::{missing_entry, storage_info},
    utils::{
        display_name, is_storage_name, lock_storage, lock_storage_shared, open, open_write,
        require_storage, storage_name, storage_password,
    },
};

pub(crate) fn run() -> io::Result<()> {
    let args = PswdArgs::parse();
    use crate::args::Commands::*;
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
            if let Some(message) = init::init(&storage.unwrap_or(args.path), args.password_stdin)? {
                println!("{message}");
            }
            Ok(())
        }
        Compact { storage } => compact::compact(&storage.unwrap_or(args.path), args.password_stdin),
        Recover { storage } => {
            println!(
                "{}",
                compact::recover(&storage.unwrap_or(args.path), args.password_stdin)?
            );
            Ok(())
        }
        List { target } => {
            let master = storage_password(&args.path, args.password_stdin)?;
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
            let master = storage_password(&args.path, args.password_stdin)?;
            rename_entry(&args.path, &master, &old, &new, force)
        }
        Remove { name, force } => {
            let name = storage_name(&name);
            let master = storage_password(&args.path, args.password_stdin)?;
            remove_entry(&args.path, &master, &name, force)
        }
        Show { name, clip, yes } => {
            let master = storage_password(&args.path, args.password_stdin)?;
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
            let master = storage_password(&args.path, args.password_stdin)?;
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
            let master = storage_password(&args.path, args.password_stdin)?;
            insert_entry(&args.path, &master, &name, multiline, force)
        }

        Edit { name } => {
            let master = storage_password(&args.path, args.password_stdin)?;
            let name = storage_name(&name);
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            if let Some(message) = edit_entry(&mut storage, &name)? {
                eprintln!("{message}");
            }
            Ok(())
        }
        Info => {
            let master = storage_password(&args.path, args.password_stdin)?;
            storage_info(&args.path, &master)
        }
        Fs { command } => match fs::run(command, &args.path, args.timeout, args.password_stdin)? {
            FsOutcome::Done => Ok(()),
            // Plugin protocol: exit code 2 asks the caller to retry with
            // --password-stdin (or to populate the name cache first).
            FsOutcome::NeedPassword => std::process::exit(2),
        },
        ClearClipboard { time } => clipboard::clear(time),
        Import { file, force } => {
            let master = storage_password(&args.path, args.password_stdin)?;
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
