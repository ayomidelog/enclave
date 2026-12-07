# Fuzzing

`cargo fuzz` targets for the four untrusted-input parsers: frame decoding,
HTTP parsing, template/Enclavefile parsing, and network policy parsing.

Run on nightly with a fixed budget (CI):

```sh
cargo install cargo-fuzz
cd fuzz
cargo fuzz run fuzz-frame-decode -- -max_total_time=300
cargo fuzz run fuzz-http-parse -- -max_total_time=300
cargo fuzz run fuzz-template-parse -- -max_total_time=300
cargo fuzz run fuzz-policy-parse -- -max_total_time=300
```

New crashes go in as regression seeds under `fuzz/seeds/<target>/`.

The pinned toolchain here is stable, which cannot run libfuzzer. The same entry points are exercised on stable by `tests/fuzz_corpus.rs`: every seed plus deterministic mutations, failing on any panic. Scale it with
`FUZZ_ITERS` (default 2000 per target).
