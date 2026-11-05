//! Baseline benchmarks for `tck-frame/v1` seal/open and record CID encoding.
//!
//! Run with `cargo bench -p keytog-core`.

#![allow(missing_docs)] // `criterion_group!` generates an undocumented `benches` fn.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use keytog_core::attest::content_cid;
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, open_object, seal_object};
use keytog_core::datamodel::record_cid;
use keytog_core::keys::ObjectDek;

fn container(c: &mut Criterion) {
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let context = ObjectContext {
        vault_id: VaultId::new([0x11; 16]),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new([0x22; 16]),
    };
    let plaintext = vec![0x5Au8; 1_048_576];

    let mut group = c.benchmark_group("tck-frame");
    group.throughput(Throughput::Bytes(plaintext.len() as u64));
    group.bench_function("seal_1_mib", |b| {
        b.iter(|| seal_object(black_box(&plaintext), &dek, &context).expect("seal"));
    });

    let sealed = seal_object(&plaintext, &dek, &context).expect("seal");
    group.bench_function("open_1_mib", |b| {
        b.iter(|| open_object(black_box(sealed.chunks()), &dek, &context).expect("open"));
    });
    group.finish();
}

fn data_model(c: &mut Criterion) {
    let mut record = serde_json::Map::new();
    record.insert("$type".to_string(), "dev.keytog.entry".into());
    for index in 0..1000 {
        record.insert(format!("field{index:04}"), serde_json::json!(index));
    }
    let record = serde_json::Value::Object(record);

    c.bench_function("record_cid_1k_fields", |b| {
        b.iter(|| record_cid(black_box(&record)).expect("cid"));
    });

    let metadata = serde_json::json!({"$type": "dev.keytog.signature"});
    c.bench_function("content_cid_1k_fields", |b| {
        b.iter(|| {
            content_cid(
                black_box(&record),
                black_box(&metadata),
                "did:plc:bench0000000000000000",
            )
            .expect("cid")
        });
    });
}

criterion_group!(benches, container, data_model);
criterion_main!(benches);
