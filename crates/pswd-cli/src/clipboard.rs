use arboard::Clipboard;
use pswd_core::Password;
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as FmtWrite,
    io::{self, Error, Read, Result, Write as IoWrite},
    num::NonZeroU64,
    process::{Command, Stdio},
};

use crate::colors;

fn sha256(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{:02x}", b);
            s
        })
}

pub fn clear(duration: NonZeroU64) -> Result<()> {
    let mut expected = String::new();
    io::stdin().read_to_string(&mut expected)?;
    std::thread::sleep(std::time::Duration::from_secs(duration.get()));
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return Ok(());
    };
    let Ok(text) = clipboard.get_text() else {
        return Ok(());
    };
    let text = Password::from(text);
    if sha256(&text) == expected {
        clipboard.set_text("").map_err(Error::other)?;
    }
    Ok(())
}

fn clear_if_unchanged(clipboard: &mut Clipboard, expected_hash: &str) {
    if let Ok(text) = clipboard.get_text()
        && sha256(&text) == expected_hash
    {
        let _ = clipboard.set_text("");
    }
}

pub fn copy(name: &str, text: &str, delay_secs: u64) -> Result<String> {
    let mut command = if delay_secs > 0 {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg("clear-clipboard")
            .arg(format!("--time={delay_secs}"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // Don't inherit the console: the sleeper would keep its window open.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        Some((command, sha256(text)))
    } else {
        None
    };

    let mut clipboard = Clipboard::new().map_err(Error::other)?;
    clipboard.set_text(text).map_err(Error::other)?;
    if let Some((command, hash)) = command.as_mut() {
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                clear_if_unchanged(&mut clipboard, hash);
                return Err(error);
            }
        };
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            clear_if_unchanged(&mut clipboard, hash);
            return Err(Error::other("clear-clipboard stdin is not piped"));
        };
        let write_result = stdin.write_all(hash.as_bytes());
        if let Err(error) = write_result {
            let _ = child.kill();
            let _ = child.wait();
            clear_if_unchanged(&mut clipboard, hash);
            return Err(error);
        }
    }
    if delay_secs > 0 {
        Ok(format!(
            "Copied {} to clipboard. Will clear in {} seconds.",
            colors::password(name),
            delay_secs
        ))
    } else {
        Ok(format!("Copied {} to clipboard.", colors::password(name)))
    }
}
