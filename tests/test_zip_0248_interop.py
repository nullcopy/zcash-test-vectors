"""Source-selection and fixture-parity regressions for the live harness runner."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "zip248_interop", ROOT / "scripts/zip248_interop/run.py",
)
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class InteropRunnerTests(unittest.TestCase):
    def test_offline_corpus_needs_no_source_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            for relative in RUNNER.SOURCE_CRATES.values():
                crate = source / relative
                crate.mkdir(parents=True)
                (crate / "Cargo.toml").touch()
            with (
                patch("sys.argv", ["run.py", "--librustzcash", directory, "--offline-corpus"]),
                patch.object(RUNNER, "check_fixture_parity") as parity,
                patch.object(RUNNER.subprocess, "check_output", return_value="revision"),
                patch.object(RUNNER.subprocess, "run") as cargo,
            ):
                RUNNER.main()
            parity.assert_not_called()
            command = cargo.call_args.args[0]
            self.assertIn("--locked", command)
            self.assertEqual(command[-2:], ["--test", "offline_corpus"])

    def test_missing_source_crate_is_not_a_registry_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "missing source crate"):
                RUNNER.manifest(Path(directory))

    def test_manifest_uses_only_requested_source_paths(self):
        with tempfile.TemporaryDirectory(prefix='source with "quotes" ') as directory:
            source = Path(directory)
            for relative in RUNNER.SOURCE_CRATES.values():
                crate = source / relative
                crate.mkdir(parents=True)
                (crate / "Cargo.toml").touch()
            rendered = RUNNER.manifest(source)
            for key in RUNNER.SOURCE_CRATES:
                self.assertNotIn(f"@{key}@", rendered)
            self.assertEqual(rendered.count('path = "'), 6)
            self.assertNotIn("../../../zcash", rendered)
            self.assertIn('source with \\"quotes\\"', rendered)
            self.assertNotIn("@INTEROPERABILITY_TEST@", rendered)
            self.assertNotIn("@OFFLINE_CORPUS_TEST@", rendered)

    def test_fixture_parity_and_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            fixtures = source / "zcash_primitives/src/transaction/tests/data/zip_0248"
            fixtures.mkdir(parents=True)
            for name in ("zip_0248.rs",):
                (fixtures / name).write_bytes(
                    (ROOT / "test-vectors/rust" / name).read_bytes(),
                )
            effects = fixtures / "signature_effects.txt"
            effects.write_bytes(
                (ROOT / "zcash_test_vectors/zip_0248_data/signature_effects.txt").read_bytes(),
            )
            RUNNER.check_fixture_parity(source)
            fixture = fixtures / "zip_0248.rs"
            original = fixture.read_bytes()
            fixture.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "zip_0248.rs"):
                RUNNER.check_fixture_parity(source)
            fixture.write_bytes(original)
            effects.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "signature_effects"):
                RUNNER.check_fixture_parity(source)
