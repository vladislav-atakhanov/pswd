use std::{
    fmt::{self, Display},
    io::{Cursor, Read},
};

use colored::{Color, Colorize, control::SHOULD_COLORIZE};

pub fn password(name: &str) -> impl Display {
    name.bright_cyan()
}

pub fn path(path: impl ToString) -> impl Display {
    path.to_string().bright_blue()
}

#[allow(dead_code)]
struct Data<'a> {
    content: &'a str,
}

impl Display for Data<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if SHOULD_COLORIZE.should_colorize() {
            write!(
                f,
                "\x1b[{}m{}\x1b[0m",
                Color::Green.to_fg_str(),
                self.content
            )
        } else {
            f.write_str(self.content)
        }
    }
}

pub fn data(content: &str) -> impl Display + '_ {
    Data { content }
}

pub fn data_from(reader: impl Read) -> impl Read {
    let (prefix, suffix) = if SHOULD_COLORIZE.should_colorize() {
        (format!("\x1b[{}m", Color::Green.to_fg_str()), "\x1b[0m")
    } else {
        (String::new(), "")
    };

    Cursor::new(prefix).chain(reader).chain(Cursor::new(suffix))
}
