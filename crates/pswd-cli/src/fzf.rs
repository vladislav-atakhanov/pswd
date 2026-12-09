use std::{
    io::{self, Error, ErrorKind, Write},
    process::{Command, Stdio},
};

fn run_fzf(candidates: &[String], print_query: bool) -> io::Result<(Option<i32>, String)> {
    let mut command = Command::new("fzf");
    if print_query {
        command.arg("--print-query");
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
pub fn pick(candidates: &[String]) -> io::Result<Option<String>> {
    let (code, stdout) = run_fzf(candidates, false)?;
    match code {
        Some(0) => Ok(Some(stdout.trim_end_matches(['\n', '\r']).to_owned())),
        _ => Ok(None),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Pick {
    Selected(String),
    New(String),
    Cancelled,
}

/// Runs fzf with `--print-query`: a typed query with no selection becomes `New`.
pub fn pick_or_new(candidates: &[String]) -> io::Result<Pick> {
    let (code, stdout) = run_fzf(candidates, true)?;
    Ok(parse_pick(&stdout, code))
}

fn parse_pick(stdout: &str, code: Option<i32>) -> Pick {
    let mut lines = stdout.lines();
    let query = lines.next().unwrap_or("").trim();
    let selected = lines.next().unwrap_or("").trim();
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
    fn parse_pick_exit0_query_and_selection_selects() {
        assert_eq!(
            parse_pick("query\nselected\n", Some(0)),
            Pick::Selected("selected".to_owned())
        );
    }

    #[test]
    fn parse_pick_exit0_empty_selection_with_query_is_new() {
        assert_eq!(
            parse_pick("newname\n\n", Some(0)),
            Pick::New("newname".to_owned())
        );
    }

    #[test]
    fn parse_pick_exit1_with_query_is_new() {
        assert_eq!(
            parse_pick("newname\n", Some(1)),
            Pick::New("newname".to_owned())
        );
    }

    #[test]
    fn parse_pick_exit1_empty_query_is_cancelled() {
        assert_eq!(parse_pick("\n", Some(1)), Pick::Cancelled);
    }

    #[test]
    fn parse_pick_exit130_with_query_is_cancelled() {
        assert_eq!(parse_pick("newname\n", Some(130)), Pick::Cancelled);
    }

    #[test]
    fn parse_pick_exit0_both_empty_is_cancelled() {
        assert_eq!(parse_pick("\n\n", Some(0)), Pick::Cancelled);
    }
}
