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
        'б' => "6",
        'в' => "в",
        'г' => "r",
        'д' => "g",
        'е' => "e",
        'ё' => "e",
        'ж' => "ж",
        'з' => "3",
        'и' => "u",
        'й' => "u",
        'к' => "k",
        'л' => "л",
        'м' => "m",
        'н' => "h",
        'о' => "o",
        'п' => "n",
        'р' => "p",
        'с' => "c",
        'т' => "t",
        'у' => "y",
        'ф' => "ф",
        'х' => "x",
        'ц' => "ц",
        'ч' => "4",
        'ш' => "w",
        'щ' => "w",
        'ъ' => "b",
        'ы' => "bl",
        'ь' => "b",
        'э' => "э",
        'ю' => "ю",
        'я' => "я",
    })
}
