#!/usr/bin/env python3
"""Run the pinned reference checks against an explicitly selected source checkout."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
HARNESS = Path(__file__).resolve().parent / "rust"
SOURCE_CRATES = {
    "ZCASH_PRIMITIVES": "zcash_primitives",
    "ZCASH_PROTOCOL": "components/zcash_protocol",
    "ZCASH_ENCODING": "components/zcash_encoding",
    "ZCASH_TRANSPARENT": "zcash_transparent",
}


def manifest(source):
    template = (HARNESS / "Cargo.toml.in").read_text()
    paths = {
        key: source / relative for key, relative in SOURCE_CRATES.items()
    }
    for path in paths.values():
        if not (path / "Cargo.toml").is_file():
            raise ValueError(f"missing source crate: {path}")
    paths["INTEROPERABILITY_TEST"] = HARNESS / "interoperability.rs"
    paths["OFFLINE_CORPUS_TEST"] = HARNESS / "offline_corpus.rs"
    for key, path in paths.items():
        template = template.replace(f"@{key}@", json.dumps(str(path), ensure_ascii=False))
    return template


def check_fixture_parity(source):
    fixtures = source / "zcash_primitives/src/transaction/tests/data/zip_0248"
    for name in ("zip_0248.rs",):
        if (fixtures / name).read_bytes() != (ROOT / "test-vectors/rust" / name).read_bytes():
            raise ValueError(f"{fixtures / name} differs from the companion fixture")
    if (fixtures / "signature_effects.txt").read_bytes() != (
        ROOT / "zcash_test_vectors/zip_0248_data/signature_effects.txt"
    ).read_bytes():
        raise ValueError("signature_effects.txt differs from the companion fixture")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--librustzcash", type=Path, required=True,
                        help="source checkout to test; never fetched or replaced")
    parser.add_argument("--cargo", default="cargo", help="Cargo executable (Rust >= 1.97)")
    parser.add_argument("--offline-corpus", action="store_true",
                        help="check the assigned-NU8 corpus against current librustzcash APIs")
    args = parser.parse_args()
    source = args.librustzcash.resolve(strict=True)
    rendered = manifest(source)
    if not args.offline_corpus:
        check_fixture_parity(source)
    revision = subprocess.check_output(
        ["git", "-C", str(source), "rev-parse", "HEAD"], text=True,
    ).strip()
    status = subprocess.check_output(
        ["git", "-C", str(source), "status", "--short"], text=True,
    ).strip()
    print(f"librustzcash source: {source}\nrevision: {revision}", flush=True)
    print(f"working-tree changes:\n{status or '(clean)'}", flush=True)
    env = os.environ.copy()
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "target/zip248-interop"))
    env["RUSTFLAGS"] = env.get("RUSTFLAGS", "") + ' --cfg zcash_unstable="nu8"'
    # The generated standalone workspace contains only paths into the requested
    # source checkout. No registry version is a fallback for these dependencies.
    with tempfile.TemporaryDirectory(prefix="zip248-interop-") as directory:
        directory = Path(directory)
        (directory / "Cargo.toml").write_text(rendered)
        shutil.copyfile(HARNESS / "Cargo.lock", directory / "Cargo.lock")
        subprocess.run(
            [
                args.cargo, "test", "--locked",
                "--manifest-path", str(directory / "Cargo.toml"),
                "--test", "offline_corpus" if args.offline_corpus else "interoperability",
            ],
            env=env, cwd=ROOT, check=True,
        )


if __name__ == "__main__":
    main()
