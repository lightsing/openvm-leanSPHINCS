use auth_core::Scheme;
use auth_fixtures::{Corpus, generate, input};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("generate") => println!("{}", serde_json::to_string_pretty(&generate()).unwrap()),
        Some("input") if args.len() == 5 => {
            let corpus: Corpus =
                serde_json::from_str(&std::fs::read_to_string(&args[1]).unwrap()).unwrap();
            let scheme = match args[2].as_str() {
                "ecdsa-recover" => Scheme::EcdsaRecover,
                "leansphincs-full-native" => Scheme::LeanSphincs,
                _ => panic!("scheme"),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&input(
                    &corpus,
                    scheme,
                    args[3].parse().unwrap(),
                    &args[4]
                ))
                .unwrap()
            );
        }
        _ => panic!("usage: auth-fixtures generate | input CORPUS SCHEME BATCH CASE"),
    }
}
