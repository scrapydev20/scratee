//! Dev helper: print the tokens `scratee_core::tokenize` produces for real text.
//!
//! ```text
//! cargo run -p scratee-core --example tokenize -- fixtures/sample-doc.md
//! echo "Call `parseFlow()` on café" | cargo run -p scratee-core --example tokenize
//! ```

use std::io::Read;

fn main() -> std::io::Result<()> {
    let input = match std::env::args().nth(1) {
        Some(path) => std::fs::read_to_string(path)?,
        None => {
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            buf
        }
    };

    let tokens = scratee_core::tokenize(&input);
    println!("{:>6} {:>6}  {:<11} TEXT", "START", "END", "CONTEXT");
    for t in &tokens {
        // Re-slice the original input to prove the span is exact.
        let ok = if input.get(t.span.start..t.span.end) == Some(t.text) {
            ""
        } else {
            "  <-- SPAN MISMATCH"
        };
        println!(
            "{:>6} {:>6}  {:<11} {}{ok}",
            t.span.start,
            t.span.end,
            format!("{:?}", t.context),
            t.text
        );
    }
    println!("\n{} tokens, {} bytes", tokens.len(), input.len());
    Ok(())
}
