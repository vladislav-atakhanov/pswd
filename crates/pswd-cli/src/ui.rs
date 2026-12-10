use std::{
    io::{self, Error, ErrorKind, IsTerminal, Result, Write},
    time::Duration,
};

use pswd_core::Password;

use crate::utils::{StoragePath, display_name, is_storage_name, lock_storage_shared, open};

pub(crate) fn storage_usage(path: &StoragePath, master: &Password) -> Result<(u64, u64)> {
    let _lock = lock_storage_shared(path)?;
    let mut storage = open(path, master)?;
    let file_size = std::fs::metadata(path.as_ref())?.len();
    let garbage = file_size.saturating_sub(storage.live_bytes()?);
    Ok((garbage, file_size))
}

pub(crate) fn percent(part: u64, total: u64) -> u64 {
    if total == 0 {
        0
    } else {
        (part as u128 * 100 / total as u128) as u64
    }
}

pub(crate) fn storage_info(path: &StoragePath, master: &Password) -> Result<()> {
    let (garbage, file_size) = storage_usage(path, master)?;
    println!(
        "Garbage: {garbage} / {file_size} ({}%)",
        percent(garbage, file_size)
    );
    Ok(())
}

pub(crate) fn list_entries(
    path: &StoragePath,
    master: &Password,
) -> Result<Vec<(String, Duration)>> {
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

pub(crate) fn format_age(age: Duration) -> String {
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

pub(crate) fn strip_age(value: &str) -> &str {
    value
        .rsplit_once('\t')
        .map_or(value, |(name, _)| name.trim_end())
}

/// Formats entries as aligned fzf rows: the name column is padded to the
/// longest name and the age column is right-aligned, so ages line up.
pub(crate) fn entry_candidates(entries: &[(String, Duration)], now: Duration) -> Vec<String> {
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

pub(crate) fn confirm(prompt: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        return Err(Error::other("Refusing to confirm without a terminal"));
    }

    eprint!("{prompt}? [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
}

pub(crate) fn confirm_display(name: &str) -> Result<bool> {
    confirm(&format!("Display password for {name} on screen"))
}

pub(crate) fn missing_entry(target: &str) -> Error {
    if target.is_empty() {
        Error::other("Storage is empty")
    } else {
        Error::other(format!("{:?} not found", display_name(target)))
    }
}

pub(crate) fn already_exists<T>(name: &str) -> Result<T> {
    Err(Error::new(
        ErrorKind::AlreadyExists,
        format!("{} already exists", name),
    ))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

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
}
