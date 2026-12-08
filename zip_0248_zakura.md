# ZIP 248 interoperability checks

The reference is `zakura-core/common` at
[`a50463f481bccb8eff0ac2429bb206293f22174d`](https://github.com/zakura-core/common/tree/a50463f481bccb8eff0ac2429bb206293f22174d).

`zcash_test_vectors/zip_0248_data/zakura/{oracle.py,vectors.rs}` are unmodified copies of its
`scripts/zip248/oracle.py` and
`crates/zcash_primitives/src/transaction/v7/tests/vectors.rs`.
They are distributed under the accompanying Apache-2.0 license and copyright
notice. Their SHA-256 checksums are verified before generation.

## Offline corpus checks

```sh
python3 -m zcash_test_vectors.zip_0248_zakura -t rust
python3 -m unittest discover -s tests -p test_zip_0248_zakura.py
./regenerate.sh all zip_0248_zakura
```

Generation first validates all five original vectors, including their 24
signature digests, against the unmodified reference oracle. Adapted expectations
come from that oracle with explicitly isolated draft adjustments. Each generated
row retains wire bytes, txid, authorizing commitment, prevout amounts/scripts,
signature-context labels and all signature digests. Labels are semicolon-separated
and correspond positionally to the digest list. Tests compare all fields with the
checked-in JSON output.

The standalone `offline_corpus` Rust target checks five adapted transactions
and all 24 signature contexts against an explicitly selected librustzcash
checkout. It checks byte and typed serialization, transaction identifiers,
authorizing commitments, and signature digests:

```sh
python3 scripts/zip248_interop/run.py \
  --librustzcash /path/to/librustzcash --offline-corpus
```

Its `scripts/zip248_interop/rust/assigned_nu8_corpus.rs` uses the assigned version
group ID `0x8787A320` and NU8 branch ID `0x42E13092`. Regenerate it from
`zcash-test-vectors` revision `9442c6032b8693671c531b20ecddf5bbbbf4c43b`:

```sh
PYTHONPATH=/path/to/zcash-test-vectors-at-9442c603 python3 - <<'PY' \
  | rustfmt --edition 2021 > scripts/zip248_interop/rust/assigned_nu8_corpus.rs
import sys
from zcash_test_vectors import zip_0248_zakura

zip_0248_zakura.BRANCH_ID = 0x42E13092
sys.argv = ['regenerate', '-t', 'rust']
zip_0248_zakura.main()
PY
```

The corpus is derived from the reference material licensed and attributed in
`zcash_test_vectors/zip_0248_data/zakura/`. It is stored entirely here; the
offline target does not require Zakura fixtures in the librustzcash checkout.
This target uses the fallible signature-hashing API in librustzcash revision
`a3adcd1a63647de27115767414468d33c66c2877` and its descendants. It is selected
separately from the live target, whose source pin and API checkpoint differ.

The revisions do not have the same wire format. The adaptation follows
`zcash/zips` revision `d9a4404fa35331f41c07dba34a0cd7aabad74dc2`.
The adapter:

- substitutes provisional version-group `0x6e755f38` and branch `0xfffffffb` IDs;
- moves lock time out of the common header and into transparent effecting data
  exactly when transparent inputs exist;
- uses `ZTxIdHeadersH_v7` and `ZTxIdTranspaH_v7`.
- translates the scalar coinbase deposit into an empty map when zero, or a
  single deposit into lockbox identifier 0 otherwise; the coinbase hash domain
  remains `ZTxIdCoinbasHash`.

Non-coinbase bundle payloads apart from transparent lock time, value deltas,
authorizing bytes, previous-output values,
scripts, and signature positions are preserved. The frozen proofs and signatures
are not valid; these are digest and structural/transaction-local checks, not proof
verification or network compatibility evidence.

## Live implementation and interpreter checks

```sh
python3 scripts/zip248_interop/run.py --librustzcash /path/to/librustzcash
```

The live Rust checks are maintained here under `scripts/zip248_interop/rust/`.
The runner requires an explicit librustzcash source checkout; all four direct
librustzcash crate dependencies use absolute paths into that checkout. It logs
the source SHA and working-tree status. The live target checks that the
non-Zakura offline fixtures match this repository before running Cargo with
the checked-in lockfile.
There is no fallback to a published librustzcash crate. The workflow pins
`zcash/librustzcash` commit `4e5043ddc84ddfa3c8dae5869f07883e8d0a344f`;
select a new checkout explicitly when testing another implementation revision.

This unpublished test crate requires Rust 1.97 or newer because the
pinned Zakura crates require it. It has its own lockfile and does not change the
consumer's MSRV or production dependencies. Its first build fetches the pinned
reference crates. It uses the unmodified original vectors and the generated
adapted corpus from this repository, not a reference checkout in librustzcash.
The interpreter regressions are adapted from the pinned revision's
`crates/zcash_script/src/interpreter.rs`, under Apache-2.0; the copyright notice
and license are in `zcash_test_vectors/zip_0248_data/zakura/`.

It compares our bundle commitments with Zakura's native implementations by
supplying our digests to its envelope combiner. For transparent effects, it
compares the unchanged prevout, sequence, and output digests through the reference
draft's transparent root. It compares all authorizing bundle digests directly.
Coinbase comparison uses an explicit projection back to the reference's scalar
format; the new deposit-map commitment is checked against the adapted Python
oracle, not claimed as direct interoperability with the old implementation.
Zakura's native roots must also match its original frozen expectations.
Both validators must accept every source vector and reject matching mutations for
null prevouts, disabled Orchard-family bundles, coinbase Orchard actions, and
transparent output accounting.

The interpreter tests cover failed checks followed by `NOT`, skipped multisig
signatures, both `VERIFY` opcodes, P2SH, empty signatures, dummy elements, and
unexecuted branches. An additional test verifies a real transparent transaction
signed by our builder, then changes only its ECDSA hash-type byte: Zakura's
interpreter accepts the signature without the v7 flag and rejects it with
`SigHashAllOnly`.

The dedicated ZIP 248 interoperability workflow runs these live checks on relevant
companion pull requests against the pinned source SHA. Manual runs select a
public librustzcash repository and full commit SHA; use this to check a proposed
source update. The workflow does not run on `pull_request_target`, persist Git
credentials, or expose repository secrets to either implementation. Actions and
reference dependencies are pinned. Updating the source pin requires an explicit
workflow change; a passing run does not validate a different source SHA.

These tests exercise the consumer's script-enforcement responsibility using
Zakura's interpreter. They do not add that flag to the production `zcash_script`
dependency, and do not make `TransactionBytes::validate_v7` execute scripts.
