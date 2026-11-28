macro_rules! matcher {
    ($input:expr, {
        $($from:literal => $to:literal),* $(,)?
    }) => {{
        let mut output = String::with_capacity($input.len());

        for c in $input.chars() {
            match c {
                $(
                    $from => output.push_str($to),
                )*
                _ => output.push(c),
            }
        }

        output
    }};
}
pub fn transliterate(input: &str) -> String {
    let input = input.to_lowercase();

    matcher!(input, {
        'а' => "a",
        'б' => "b",
        'в' => "v",
        'г' => "g",
        'д' => "d",
        'е' => "e",
        'ё' => "yo",
        'ж' => "zh",
        'з' => "z",
        'и' => "i",
        'й' => "j",
        'к' => "k",
        'л' => "l",
        'м' => "m",
        'н' => "n",
        'о' => "o",
        'п' => "p",
        'р' => "r",
        'с' => "s",
        'т' => "t",
        'у' => "u",
        'ф' => "f",
        'х' => "h",
        'ц' => "c",
        'ч' => "ch",
        'ш' => "sh",
        'щ' => "sch",
        'ъ' => "j",
        'ы' => "y",
        'ь' => "j",
        'э' => "e",
        'ю' => "ju",
        'я' => "ja",
    })
}
