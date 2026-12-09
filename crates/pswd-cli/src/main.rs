mod args;
mod clipboard;
mod colors;
mod compact;
mod fzf;
mod generate;
mod init;
mod utils;

use std::{
    fs::{self, File},
    io::{self, BufRead, Error, ErrorKind, IsTerminal, Read, Result, Write},
    num::NonZeroUsize,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use args::PswdArgs;
use clap::Parser;
use pswd_core::{PassName, Password, Storage};
use utils::{
    create_private_new, display_name, is_storage_name, lock_storage, lock_storage_shared, open,
    open_write, storage_name, storage_password,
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
            // Declining only suppresses printing; the password is still generated and stored.
            let show = clip || yes || confirm_display(display_name(&name))?;
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            let exists = storage.exists(&name)?;
            if !force && exists {
                return already_exists(display_name(&name));
            }
            let password = generate::generate_password(length, true, !no_symbols)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(Error::other)?;
            if exists {
                storage.replace_first_line(&name, &password, now)?;
            } else {
                let mut content = password.clone();
                content.push('\n');
                storage.insert(&name, &mut content.as_bytes(), now)?;
            }
            if clip {
                clipboard::copy(display_name(&name), &password, args.timeout)
            } else {
                if show {
                    println!(
                        "The generated password for {} is: {}",
                        colors::password(display_name(&name)),
                        colors::data(&password)
                    );
                } else {
                    println!(
                        "The generated password for {} was saved.",
                        colors::password(display_name(&name))
                    );
                }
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

        Edit { name } => {
            let master = storage_password(&args.path)?;
            let name = if let Some(name) = name {
                storage_name(&name)
            } else {
                // Read candidates, then release the lock while fzf is interactive.
                // Empty names still open fzf so the user can type a new name.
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
                match fzf::pick_or_new(&names)? {
                    fzf::Pick::Selected(selected) | fzf::Pick::New(selected) => {
                        storage_name(&selected)
                    }
                    fzf::Pick::Cancelled => return Ok(()),
                }
            };
            let _lock = lock_storage(&args.path)?;
            let mut storage = open_write(&args.path, &master)?;
            edit_entry(&mut storage, &name)
        }
        Info => {
            let master = storage_password(&args.path)?;
            let _lock = lock_storage_shared(&args.path)?;
            let mut storage = open(&args.path, &master)?;
            let file_size = std::fs::metadata(args.path.as_ref())?.len();
            let live = storage.live_bytes()?;
            let garbage = file_size.saturating_sub(live);
            let percent = if file_size == 0 {
                0
            } else {
                (garbage as u128 * 100 / file_size as u128) as u64
            };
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
    ] {
        if let Some(candidate) = candidate {
            let trimmed = candidate.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Opens an entry in `$EDITOR` and replaces its contents with the result,
/// creating the entry if it does not exist yet. Exits without changes if the
/// editor aborts or writes nothing new.
fn edit_entry(storage: &mut Storage<File>, name: &str) -> Result<()> {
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
        .map_err(|e| Error::new(ErrorKind::Other, format!("failed to run editor: {e}")))?;
    if !status.success() {
        return Err(Error::new(
            ErrorKind::Other,
            "editor exited with non-zero status; changes discarded",
        ));
    }

    let mut new_content = Vec::new();
    File::open(&temp_path)?.read_to_end(&mut new_content)?;

    if new_content == content {
        eprintln!("{} unchanged", display_name(name));
        return Ok(()); // no changes: keep storage untouched
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?;
    storage.insert(name, &mut new_content.as_slice(), now)?;
    if existed {
        eprintln!("{} updated", display_name(name));
    } else {
        eprintln!("{} created", display_name(name));
    }
    Ok(())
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
        edit_entry(&mut storage, "test.txt").unwrap();
        assert_eq!(read_entry(&mut storage, "test.txt"), b"changed\n");

        // Editor leaves the file alone: no-op, entry still valid.
        unsafe { std::env::set_var("EDITOR", &editor_noop) };
        edit_entry(&mut storage, "test.txt").unwrap();
        assert_eq!(read_entry(&mut storage, "test.txt"), b"changed\n");

        // Editor aborts: error, and the entry is untouched.
        unsafe { std::env::set_var("EDITOR", &editor_fail) };
        assert!(edit_entry(&mut storage, "test.txt").is_err());
        assert_eq!(read_entry(&mut storage, "test.txt"), b"changed\n");

        // Missing entry with content written by the editor: created.
        unsafe { std::env::set_var("EDITOR", &editor_ok) };
        edit_entry(&mut storage, "brand-new.txt").unwrap();
        assert!(storage.exists("brand-new.txt").unwrap());
        assert_eq!(read_entry(&mut storage, "brand-new.txt"), b"changed\n");

        // Missing entry left empty by the editor: nothing created.
        unsafe { std::env::set_var("EDITOR", &editor_noop) };
        edit_entry(&mut storage, "never-created.txt").unwrap();
        assert!(!storage.exists("never-created.txt").unwrap());

        let _ = fs::remove_file(&vault);
        let _ = fs::remove_file(&editor_ok);
        let _ = fs::remove_file(&editor_noop);
        let _ = fs::remove_file(&editor_fail);
    }
}
