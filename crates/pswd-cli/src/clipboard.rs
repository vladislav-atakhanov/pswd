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

pub fn copy(name: &str, text: &str, delay_secs: u64) -> Result<()> {
    if delay_secs > 0 {
        let exe = std::env::current_exe()?;
        let hash = sha256(text);
        let mut command = Command::new(exe);
        command
            .arg("clear-clipboard")
            .arg(format!("--time={}", delay_secs))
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
        let mut child = command.spawn()?;
        child
            .stdin
            .take()
            .ok_or_else(|| Error::other("clear-clipboard stdin is not piped"))?
            .write_all(hash.as_bytes())?;
    }

    let mut clipboard = Clipboard::new().map_err(Error::other)?;
    clipboard.set_text(text).map_err(Error::other)?;
    if delay_secs > 0 {
        println!(
            "Copied {} to clipboard. Will clear in {} seconds.",
            colors::password(name),
            delay_secs
        );
    } else {
        println!("Copied {} to clipboard.", colors::password(name));
    }
    Ok(())
}
