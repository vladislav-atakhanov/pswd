use std::num::NonZeroUsize;

use getrandom::fill;
use pswd_core::Password;

const ALPHABETS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const NUMBERS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"~`!@#$%^&*()-_+={}[]|\\:;\"'<>,./?";

fn random_index(max: usize) -> Result<usize, getrandom::Error> {
    let zone = 256 / max * max;
    let mut byte = [0u8; 1];

    loop {
        fill(&mut byte)?;

        let value = byte[0] as usize;

        if value < zone {
            return Ok(value % max);
        }
    }
}

pub fn generate_password(
    length: NonZeroUsize,
    numbers: bool,
    symbols: bool,
) -> Result<Password, getrandom::Error> {
    let character_sets: Vec<&[u8]> = match (numbers, symbols) {
        (true, true) => vec![ALPHABETS, NUMBERS, SYMBOLS],
        (true, false) => vec![ALPHABETS, NUMBERS],
        (false, true) => vec![ALPHABETS, SYMBOLS],
        (false, false) => vec![ALPHABETS],
    };

    let weights: &[usize] = match (numbers, symbols) {
        (true, true) => &[6, 2, 2],
        (true, false) | (false, true) => &[8, 2],
        (false, false) => &[10],
    };

    let mut password = Password::from(String::with_capacity(length.get()));

    for _ in 0..length.get() {
        let set_index = random_index(weights.iter().sum())?;

        let mut index = set_index;
        let selected_set = weights
            .iter()
            .position(|&weight| {
                if index < weight {
                    true
                } else {
                    index -= weight;
                    false
                }
            })
            .unwrap();

        let set = character_sets[selected_set];
        let char_index = random_index(set.len())?;

        password.push(set[char_index] as char);
    }

    Ok(password)
}
