use std::{
    fmt::Display,
    io::{Cursor, Read},
};

use colored::{Color, Colorize, control::SHOULD_COLORIZE};

pub fn password(name: &str) -> impl Display {
    name.bright_cyan()
}

pub fn path(path: impl ToString) -> impl Display {
    path.to_string().bright_blue()
}

pub fn data(content: &str) -> impl Display {
    let bytes = content.as_bytes();
    let mut reader = data_from(bytes);
    let mut out = String::new();
    reader.read_to_string(&mut out).unwrap();
    out
}

pub fn data_from(reader: impl Read) -> impl Read {
    let (prefix, suffix) = if SHOULD_COLORIZE.should_colorize() {
        (format!("\x1b[{}m", Color::Green.to_fg_str()), "\x1b[0m")
    } else {
        (String::new(), "")
    };

    Cursor::new(prefix).chain(reader).chain(Cursor::new(suffix))
}
