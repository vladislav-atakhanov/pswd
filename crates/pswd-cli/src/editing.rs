use std::{
    fs::{self, File},
    io::{self, BufRead, Error, ErrorKind, IsTerminal, Read, Result, Write},
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use pswd_core::{Password, Storage};

use crate::utils::{create_private_new, display_name};

/// Removes the temporary editor file when it goes out of scope, so no
/// plaintext lingers in /tmp after the edit finishes (or fails).
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(crate) fn resolve_editor(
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
pub(crate) fn edit_entry(storage: &mut Storage<File>, name: &str) -> Result<Option<String>> {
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

pub(crate) fn trim_line_ending(line: &mut Password) {
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
}

pub(crate) fn read_insert_content(name: &str, multiline: bool) -> Result<Password> {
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
    use crate::test_util::*;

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
