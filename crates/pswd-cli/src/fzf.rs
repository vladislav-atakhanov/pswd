use std::{
    io::{self, Error, ErrorKind, Write},
    process::{Command, Stdio},
};

const HINT_PICK: &str = "Enter select · Esc cancel · type to filter";

const HINT_PICK_OR_NEW: &str =
    "Enter open · Ctrl-X new · Ctrl-O storage actions · Esc lock · Ctrl-C quit";

fn run_fzf(
    candidates: &[String],
    print_query: bool,
    prompt: Option<&str>,
    expect: Option<&str>,
    header: Option<&str>,
    footer: Option<&str>,
    name_field: bool,
) -> io::Result<(Option<i32>, String)> {
    let mut command = Command::new("fzf");
    if print_query {
        command.arg("--print-query");
    }
    if name_field {
        command.arg("--delimiter=\\t");
        command.arg("--nth=1");
    }
    if let Some(expect) = expect {
        command.arg(format!("--expect={expect}"));
    }
    if let Some(prompt) = prompt {
        command.arg(format!("--prompt={prompt}"));
    }
    if let Some(header) = header {
        command.arg(format!("--header={header}"));
    }
    if let Some(footer) = footer {
        command.arg(format!("--footer={footer}"));
    }
    let mut child = match command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(Error::new(ErrorKind::NotFound, "fzf is not installed"));
        }
        Err(error) => return Err(error),
    };

    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Error::other("fzf stdin is not piped"))?;
        for candidate in candidates {
            // fzf may close stdin early on cancel; its exit code decides the outcome.
            if writeln!(stdin, "{candidate}").is_err() {
                break;
            }
        }
    }

    let output = child.wait_with_output()?;
    let code = output.status.code();
    match code {
        Some(0) | Some(1) | Some(130) | None => {}
        Some(_) => return Err(Error::other("fzf failed")),
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "fzf returned invalid UTF-8"))?;
    Ok((code, stdout))
}

/// Runs fzf over the candidates and returns the chosen one.
/// `None` means cancelled (Esc/Ctrl-C) or nothing matched.
pub fn pick(candidates: &[String], prompt: Option<&str>) -> io::Result<Option<String>> {
    let (code, stdout) = run_fzf(
        candidates,
        false,
        prompt,
        None,
        Some(HINT_PICK),
        None,
        false,
    )?;
    match code {
        Some(0) => Ok(Some(stdout.trim_end_matches(['\n', '\r']).to_owned())),
        _ => Ok(None),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Pick {
    Selected(String),
    New(String),
    StorageActions,
    Lock,
    Cancelled,
}

/// Runs fzf with `--print-query` and `--expect=esc,ctrl-x,ctrl-o`: Enter selects
/// the highlighted entry, Ctrl-X accepts the typed query as a new name even when
/// it fuzzy-matches an existing one, Ctrl-O opens storage-wide actions, Esc locks
/// the storage and asks for the master password again.
pub fn pick_or_new(
    candidates: &[String],
    prompt: Option<&str>,
    garbage_percent: u64,
    footer: Option<&str>,
) -> io::Result<Pick> {
    let header = format!("{HINT_PICK_OR_NEW} · Garbage: {garbage_percent}%");
    let (code, stdout) = run_fzf(
        candidates,
        true,
        prompt,
        Some("esc,ctrl-x,ctrl-o"),
        Some(&header),
        footer,
        true,
    )?;
    Ok(parse_pick(&stdout, code))
}

fn parse_pick(stdout: &str, code: Option<i32>) -> Pick {
    let mut lines = stdout.lines();
    let query = lines.next().unwrap_or("").trim();
    let key = lines.next().unwrap_or("").trim();
    let selected = lines.next().unwrap_or("").trim();
    match key {
        "esc" => return Pick::Lock,
        "ctrl-x" => {
            return if query.is_empty() {
                Pick::Cancelled
            } else {
                Pick::New(query.to_owned())
            };
        }
        "ctrl-o" => return Pick::StorageActions,
        _ => {}
    }
    match code {
        Some(0) => {
            if !selected.is_empty() {
                Pick::Selected(selected.to_owned())
            } else if !query.is_empty() {
                Pick::New(query.to_owned())
            } else {
                Pick::Cancelled
            }
        }
        Some(1) => {
            if !query.is_empty() {
                Pick::New(query.to_owned())
            } else {
                Pick::Cancelled
            }
        }
        _ => Pick::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::{Pick, parse_pick};

    #[test]
    fn parse_pick_maps_fzf_output_to_pick() {
        for (stdout, code, expected) in [
            // Enter with a highlighted selection selects it.
            (
                "query\n\nselected\n",
                Some(0),
                Pick::Selected("selected".to_owned()),
            ),
            // Enter with only a query creates it.
            ("newname\n\n\n", Some(0), Pick::New("newname".to_owned())),
            // Exit 1 (no match) keeps a typed query.
            ("newname\n\n", Some(1), Pick::New("newname".to_owned())),
            ("\n\n", Some(1), Pick::Cancelled),
            ("newname\n\n", Some(130), Pick::Cancelled),
            ("\n\n\n", Some(0), Pick::Cancelled),
            // "mai" fuzzy-matches "mail", but Ctrl-X means: create "mai".
            ("mai\nctrl-x\nmail\n", Some(0), Pick::New("mai".to_owned())),
            ("\nctrl-x\nmail\n", Some(0), Pick::Cancelled),
            ("query\nesc\nselected\n", Some(0), Pick::Lock),
            ("\nctrl-o\nmail\n", Some(0), Pick::StorageActions),
        ] {
            assert_eq!(
                parse_pick(stdout, code),
                expected,
                "stdout {stdout:?} code {code:?}"
            );
        }
    }
}
