use std::{
    io::{self, Error, ErrorKind, Write},
    process::{Command, Stdio},
};

/// Runs fzf over the candidates and returns the chosen one.
/// `None` means cancelled (Esc/Ctrl-C) or nothing matched.
pub fn pick(candidates: &[String]) -> io::Result<Option<String>> {
    let mut child = match Command::new("fzf")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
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
    match output.status.code() {
        Some(0) => {}
        Some(1) | Some(130) | None => return Ok(None),
        Some(_) => return Err(Error::other("fzf failed")),
    }

    let selected = String::from_utf8(output.stdout)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "fzf returned invalid UTF-8"))?;
    Ok(Some(selected.trim_end_matches(['\n', '\r']).to_owned()))
}
