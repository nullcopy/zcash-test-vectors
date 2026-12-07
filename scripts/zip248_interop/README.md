# ZIP 248 live interoperability checks

Run from any directory with Python 3.9+ and Rust 1.97+:

```sh
python3 /path/to/zcash-test-vectors/scripts/zip248_interop/run.py \
  --librustzcash /path/to/librustzcash
```

The librustzcash source is required explicitly. The runner renders
`rust/Cargo.toml.in` in a temporary standalone workspace and uses the checked-in
lockfile. `CARGO_TARGET_DIR` overrides the default `target/zip248-interop` build
directory. The source checkout is not modified.

See `../../zip_0248_zakura.md` for the source pin, attribution, draft adaptations,
coverage, fixture regeneration, and workflow source-selection policy.
