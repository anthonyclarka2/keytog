//! Writes newline-delimited hex nonces to stdout.
//!
//! Verification aid for the Linux `file-type` oracle:
//! `cargo run -p keytog-core --example dump_nonces -- 10000`.

use std::io::{self, Write};

fn main() {
    let count = std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(10_000);

    let stdout = io::stdout();
    let mut output = io::BufWriter::new(stdout.lock());

    for _ in 0..count {
        let nonce = keytog_core::nonce::generate_nonce().expect("nonce");
        writeln!(output, "{}", hex::encode(nonce)).expect("write nonce");
    }
}
