use std::fmt::Display;

use colored::Colorize;

pub fn password(name: &str) -> impl Display {
    name.bright_cyan()
}

pub fn path(path: impl ToString) -> impl Display {
    path.to_string().bright_blue()
}

pub fn data(content: &str) -> impl Display + '_ {
    content.green()
}
