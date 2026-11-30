use arboard::Clipboard;
use pswd_core::Password;
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    io::{Error, Result},
    num::NonZeroU64,
    process::{Command, Stdio},
};

use crate::colors;

pub fn clear(duration: NonZeroU64, hash: Option<String>) -> Result<()> {
    std::thread::sleep(std::time::Duration::from_secs(duration.get()));
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return Ok(());
    };
    let Ok(text) = clipboard.get_text() else {
        return Ok(());
    };
    let text = Password::from(text);
    let should_clear = match hash {
        Some(expected) => sha256(&text) == expected,
        None => true,
    };
    if should_clear {
        clipboard.set_text("").map_err(Error::other)?;
    }
    Ok(())
}

pub fn sha256(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{:02x}", b);
            s
        })
}

pub fn copy(name: &str, text: &str, delay_secs: u64) -> Result<()> {
    if delay_secs > 0 {
        let exe = std::env::current_exe()?;
        let hash = sha256(text);
        Command::new(exe)
            .arg("clear-clipboard")
            .arg(format!("--time={}", delay_secs))
            .arg(format!("--hash={}", hash))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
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
