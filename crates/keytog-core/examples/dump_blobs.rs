//! Writes newline-delimited hex of full 1 MiB `tck-frame/v1` blobs to stdout.
//!
//! Verification aid for `scripts/file_type_oracle.mjs`. The oracle must see
//! whole blobs: `file-type` checks offsets past 23, which a 24-byte nonce
//! cannot show. `--control` appends one random blob with BDAV sync bytes,
//! which the oracle must report as `video/mp2t`.
//!
//! `cargo run -p keytog-core --example dump_blobs -- [objects] [--control]`

use std::io::{self, Write};

use keytog_core::container::{CHUNK_TOTAL_LEN, ObjectContext, ZoneId, seal_object};
use keytog_core::keys::ObjectDek;

fn main() {
    let mut objects = 2usize;
    let mut control = false;
    for argument in std::env::args().skip(1) {
        if argument == "--control" {
            control = true;
        } else {
            objects = argument.parse().expect("object count");
        }
    }

    let stdout = io::stdout();
    let mut output = io::BufWriter::new(stdout.lock());
    let plaintext = vec![0x5Au8; 5 * 1024 * 1024];
    let context = ObjectContext {
        vault_id: [0x11; 16],
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: [0x22; 16],
    };

    for _ in 0..objects {
        let dek = ObjectDek::generate().expect("OS CSPRNG");
        let sealed = seal_object(&plaintext, &dek, &context).expect("seal");
        for chunk in sealed.chunks() {
            writeln!(output, "{}", hex::encode(chunk)).expect("write blob");
        }
    }

    if control {
        let mut blob = vec![0u8; CHUNK_TOTAL_LEN];
        getrandom::fill(&mut blob).expect("OS CSPRNG");
        blob[4] = 0x47;
        blob[196] = 0x47;
        writeln!(output, "{}", hex::encode(blob)).expect("write control blob");
    }
}
