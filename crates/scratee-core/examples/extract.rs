//! Dev helper: run the full extractor on real text and print pretty JSON.
//! (The `scratee extract` CLI is Milestone 3.)
//!
//! ```text
//! cargo run -p scratee-core --example extract -- fixtures/sample-doc.md
//! echo 'Fix `E0382` in `parseFlow()`' | cargo run -p scratee-core --example extract
//! ```

use std::io::Read;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = match std::env::args().nth(1) {
        Some(path) => std::fs::read_to_string(path)?,
        None => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            buf
        }
    };
    let result = scratee_core::Extractor::default_tech()?.extract(&input);
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
