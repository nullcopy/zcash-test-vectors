#!/usr/bin/env python3
"""Recompute fixed ZIP 248 digest fixtures using only the Python standard library.

Usage and coverage: zip_0248.md.
No Rust implementation, build product, network access, or random source is used.
"""

import hashlib
import io
from pathlib import Path

from .output import render_args, render_tv

# ZIP 248 draft revision defining the digest encodings implemented below.
SPEC = (
    "https://raw.githubusercontent.com/zcash/zips/"
    "d9a4404fa35331f41c07dba34a0cd7aabad74dc2/zips/zip-0248.rst"
)
# Header fields used by the fixtures; the branch ID is a local test identifier.
VERSION = 0x80000007
VERSION_GROUP_ID = 0x8787A320
BRANCH_ID = 0xFFFFFFFB
LOCK_TIME = 0
EXPIRY_HEIGHT = 100
# Fixed byte widths from the bundle definitions.
HASH_SIZE = 32
SIGNATURE_SIZE = 64
SAPLING_PROOF_SIZE = 192
ORCHARD_PROOF_BASE_SIZE = 2720
ORCHARD_PROOF_PER_ACTION_SIZE = 2272
POLL_DIGEST_SIZE = 16
# Orchard flags: enable spends and outputs, without cross-address transfers.
ORCHARD_FLAGS = 0b00000011
# Every signature here uses compactSize(1) || sighashVariant(0).
SIGHASH_INFO = b"\x01\x00"
# The coinbase fixtures' block subsidy less their lockbox deposit.
COINBASE_DELTA = 281_250_000


def le(value, width, signed=False):
    return value.to_bytes(width, "little", signed=signed)


def compact_size(value):
    """Canonical compactSize, including the full unsigned 64-bit range."""
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("compactSize outside uint64")
    if value < 0xFD:
        return bytes([value])
    for marker, width in ((0xFD, 2), (0xFE, 4), (0xFF, 8)):
        if value < 1 << (8 * width):
            return bytes([marker]) + le(value, width)
    raise ValueError("unreachable compactSize range")


def vector(data):
    return compact_size(len(data)) + data


def repeat(byte, count=HASH_SIZE):
    return bytes([byte]) * count


def h(personal, data=b""):
    # BLAKE2b personalizations shorter than 16 bytes are zero-padded by hashlib.
    # Several test-only supplied-digest domains are 15 bytes long.
    if len(personal) > 16:
        raise ValueError("BLAKE2b personalization exceeds 16 bytes")
    return hashlib.blake2b(data, digest_size=HASH_SIZE, person=personal).digest()


def tagged(entries):
    """T.3 / A.1 entries omit map counts and payload lengths."""
    return b"".join(
        compact_size(kind) + compact_size(variant) + digest
        for kind, variant, digest in entries
    )


def header(expiry_height=EXPIRY_HEIGHT):
    """T.1: the four fixed-width common transaction fields."""
    return b"".join(
        le(value, 4)
        for value in (VERSION, VERSION_GROUP_ID, BRANCH_ID, expiry_height)
    )


def transaction(deltas=(), effects=(), auth=(), expiry_height=EXPIRY_HEIGHT):
    """T.1–T.3, txid, A.1, and the authorizing-data commitment."""
    vp = b"".join(
        compact_size(kind) + compact_size(variant) + le(value, 8, signed=True)
        for kind, variant, value in deltas
    )
    nodes = {
        "header": h(b"ZTxIdHeadersH_v7", header(expiry_height)),
        "value-pool-deltas": h(b"ZTxIdVPDeltaHash", vp),
        "effects-bundles": h(b"ZTxIdEffBnd_Hash", tagged(effects)),
        "auth-bundles": h(b"ZTxAuthBnd__Hash", tagged(auth)),
    }
    nodes["txid"] = h(
        b"ZcashTxHash_" + le(BRANCH_ID, 4),
        nodes["header"] + nodes["value-pool-deltas"] + nodes["effects-bundles"],
    )
    nodes["auth"] = h(
        b"ZTxAuthHash_" + le(BRANCH_ID, 4), nodes["auth-bundles"]
    )
    return nodes


def outpoint(byte, index):
    return repeat(byte) + le(index, 4)


def transparent_effects(inputs, outputs, lock_time=LOCK_TIME):
    """T.3.0: child digests followed by lock time iff inputs are present."""
    return h(
        b"ZTxIdTranspaH_v7",
        h(b"ZTxIdPrevoutHash", b"".join(prevout for prevout, _ in inputs))
        + h(b"ZTxIdSequencHash", b"".join(le(seq, 4) for _, seq in inputs))
        + h(
            b"ZTxIdOutputsHash",
            b"".join(le(value, 8, signed=True) + vector(script)
                     for value, script in outputs),
        ) + (le(lock_time, 4) if inputs else b""),
    )


def transparent_auth(scripts):
    """A.1.0: per-input sighashInfo followed by length-prefixed scriptSig."""
    return h(
        b"ZTxAuthTransHash",
        b"".join(SIGHASH_INFO + vector(script) for script in scripts),
    )


def sapling_spends(spends):
    """T.3.2a: each fixture spend gives (cv, nullifier, rk) fill bytes."""
    return sapling_spends_fields([tuple(repeat(b) for b in spend) for spend in spends])


def sapling_spends_fields(spends):
    """T.3.2a over explicit (cv, nullifier, rk) byte fields."""
    children = b""
    if spends:
        children = (
            h(b"ZTxIdSSpendCHash", b"".join(nf for _, nf, _ in spends))
            + h(b"ZTxIdSSpendNH_v6",
                 b"".join(cv + rk for cv, _, rk in spends))
        )
    return h(b"ZTxIdSSpendsHash", children)


def sapling_effects(spends, outputs):
    """T.3.2: outputs give (cv, cmu, ephemeral key, enc, out) fill bytes."""
    return sapling_effects_fields(
        [tuple(repeat(b) for b in spend) for spend in spends],
        [(repeat(cv), repeat(cmu), repeat(epk), repeat(enc, 580), repeat(out, 80))
         for cv, cmu, epk, enc, out in outputs],
    )


def sapling_effects_fields(spends, outputs):
    """T.3.2 over explicit spend and output byte fields."""
    children = b""
    if outputs:
        children = (
            h(b"ZTxIdSOutC__Hash",
                 b"".join(cmu + epk + enc[:52]
                         for _, cmu, epk, enc, _ in outputs))
            + h(b"ZTxIdSOutM__Hash",
                 b"".join(enc[52:564] for _, _, _, enc, _ in outputs))
            + h(b"ZTxIdSOutN__Hash",
                 b"".join(cv + enc[564:] + out
                         for cv, _, _, enc, out in outputs))
        )
    return h(
        b"ZTxIdSaplingH_v7",
        sapling_spends_fields(spends) + h(b"ZTxIdSOutputHash", children),
    )


def signature(byte):
    return SIGHASH_INFO + repeat(byte, SIGNATURE_SIZE)


def sapling_auth(spend_proofs, spend_sigs, output_proofs):
    """A.1.2: anchor iff spends, then proofs/signatures in their field order."""
    return h(
        b"ZTxAuthSapliH_v7",
        (repeat(0x33) if spend_proofs else b"")
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in spend_proofs)
        + b"".join(signature(byte) for byte in spend_sigs)
        + b"".join(repeat(byte, SAPLING_PROOF_SIZE) for byte in output_proofs)
        + signature(0xDD),
    )


def orchard_effects(count, flags=ORCHARD_FLAGS, ironwood=False):
    """T.3.3 / T.3.4 over repeated action() bytes from bytes/tests.rs."""
    action = (
        repeat(0x11), repeat(0x22), repeat(0x44), repeat(0x55),
        repeat(0x66), repeat(0x88, 580), repeat(0x99, 80),
    )
    return orchard_effects_fields([action] * count, flags, ironwood)


def orchard_effects_fields(actions, flags, ironwood=False):
    """T.3.3 / T.3.4 over explicit action byte fields."""
    domains = (
        (b"ZTxIdIronwd_Hash", b"ZTxIdIrnActCH_v6",
         b"ZTxIdIrnActMH_v6", b"ZTxIdIrnActNH_v6")
        if ironwood else
        (b"ZTxIdOrchardH_v7", b"ZTxIdOrcActCHash",
         b"ZTxIdOrcActMHash", b"ZTxIdOrcActNHash")
    )
    return h(
        domains[0],
        h(domains[1], b"".join(nf + cmx + epk + enc[:52]
                              for _, nf, _, cmx, epk, enc, _ in actions))
        + h(domains[2], b"".join(enc[52:564] for *_, enc, out in actions))
        + h(domains[3], b"".join(cv + rk + enc[564:] + out
                                for cv, _, rk, _, _, enc, out in actions))
        + bytes([flags]),
    )


def orchard_auth(spend_sigs, proof_byte=0xAA, ironwood=False):
    """A.1.3 / A.1.4: aggregated proof has no compactSize prefix in the hash."""
    proof_size = (
        ORCHARD_PROOF_BASE_SIZE + ORCHARD_PROOF_PER_ACTION_SIZE * len(spend_sigs)
    )
    return h(
        b"ZTxAuthIrnwdHash" if ironwood else b"ZTxAuthOrchaH_v7",
        repeat(0x33)
        + repeat(proof_byte, proof_size)
        + b"".join(signature(byte) for byte in spend_sigs)
        + signature(0xCC),
    )


def coinbase(signals=(), deposits=((0, 31_250_000),)):
    """T.3.1, with the exact multi_signal_coinbase fixture inputs."""
    preimage = (
        le(123_456, 4) + le(312_500_000, 8)
        + compact_size(len(deposits))
        + b"".join(compact_size(identifier) + le(value, 8) for identifier, value in deposits)
        + vector(b"miner") + compact_size(len(signals))
        + b"".join(bytes(signal) for signal in signals)
    )
    if signals:
        preimage += repeat(0x7E, POLL_DIGEST_SIZE)
    return h(b"ZTxIdCoinbasHash", preimage)


def signature_vectors(txid, values, scripts, contexts):
    """S.1–S.7; txid is a raw digest, not display-byte-reversed hex."""
    amounts = h(b"ZTxTrAmountsHash", b"".join(le(v, 8, signed=True) for v in values))
    scriptkeys = h(b"ZTxTrScriptsHash", b"".join(vector(s) for s in scripts))
    nodes = {"txid-input": txid, "amounts": amounts, "scriptpubkeys": scriptkeys}
    for name, kind, context in contexts:
        preimage = b"\x00" + txid + amounts + scriptkeys
        preimage += compact_size(kind) + compact_size(0) + context
        nodes[name] = h(b"ZcashSigHash_v7_", preimage)
    return nodes


def signature_contexts():
    """Exact S.3, S.4, and S.7 inputs from v7_signature_digest_vectors."""
    values = [1000, 2000]
    scripts = [bytes.fromhex("515253"), bytes.fromhex("76a914") + repeat(0xAB, 22)]
    inputs = [(outpoint(0x11, 3), 0x01020304), (outpoint(0x22, 0), 0xFFFFFFFF)]
    contexts = []
    for index, ((prevout, seq), value, script) in enumerate(zip(inputs, values, scripts)):
        context = prevout + le(value, 8, signed=True) + vector(script)
        context += le(seq, 4) + le(index, 2)
        contexts.append((f"transparent-{index}", 0, context))
    for kind, pool, operation in (
        (2, "sapling", "spend"), (3, "orchard", "action"), (4, "ironwood", "action")
    ):
        for index in range(2):
            contexts.append((f"{pool}-{operation}-{index}", kind, le(index, 2)))
        contexts.append((f"{pool}-binding", kind, b""))
    return values, scripts, inputs, contexts


def mixed_signature_txid():
    """Derive S.2 from fixed effect fields, without a Rust digest input."""
    payloads = dict(
        line.split("=", 1)
        for line in (Path(__file__).parent / "zip_0248_data/signature_effects.txt").read_text().splitlines()
    )

    def read_exact(stream, count):
        data = stream.read(count)
        if len(data) != count:
            raise ValueError("truncated signature fixture")
        return data

    def count(stream):
        marker = read_exact(stream, 1)[0]
        if marker < 0xFD:
            return marker
        return int.from_bytes(read_exact(stream, {0xFD: 2, 0xFE: 4, 0xFF: 8}[marker]), "little")

    def fields(stream, widths):
        return tuple(read_exact(stream, width) for width in widths)

    sapling = io.BytesIO(bytes.fromhex(payloads["sapling"]))
    spends = [fields(sapling, [32, 32, 32]) for _ in range(count(sapling))]
    outputs = [fields(sapling, [32, 32, 32, 580, 80]) for _ in range(count(sapling))]
    if sapling.read():
        raise ValueError("trailing Sapling fixture fields")
    _, _, inputs, _ = signature_contexts()
    effects = [
        (0, 0, transparent_effects(inputs, [(2500, b"")])),
        (2, 0, sapling_effects_fields(spends, outputs)),
    ]
    for name, kind in [("orchard", 3), ("ironwood", 4)]:
        stream = io.BytesIO(bytes.fromhex(payloads[name]))
        actions = [
            fields(stream, [32, 32, 32, 32, 32, 580, 80])
            for _ in range(count(stream))
        ]
        flags = read_exact(stream, 1)[0]
        if stream.read():
            raise ValueError(f"trailing {name} fixture fields")
        effects.append((kind, 0, orchard_effects_fields(actions, flags, kind == 4)))
    return transaction([(0, 0, -3000), (5, 0, -500)], effects)["txid"]


def generate():
    fixtures = {"empty": transaction(), "fee": transaction([(5, 0, -10_000)])}

    def bundle(name, kind, delta, effects, auth=None):
        nodes = transaction(
            [(kind, 0, delta)],
            [(kind, 0, effects)],
            [] if auth is None else [(kind, 0, auth)],
        )
        nodes["effects-leaf"] = effects
        if auth is not None:
            nodes["auth-leaf"] = auth
        fixtures[name] = nodes

    transparent = transparent_effects([(outpoint(1, 2), 3)], [(1000, b"\x51\x52")])
    bundle("transparent", 0, -1000, transparent, transparent_auth([b"\x51"]))
    # The one-spend/one-output fixture puts 0x55 in cv and 0x66 in cmu;
    # the multi-element and directional fixtures use 0x66 in cv, 0x55 in cmu.
    spend = (0x11, 0x22, 0x44)
    output = (0x55, 0x66, 0x77, 0x88, 0x99)
    bundle("sapling", 2, -1, sapling_effects([spend], [output]),
           sapling_auth([0xAA], [0xBB], [0xCC]))
    fixtures["sapling"]["spends"] = sapling_spends([spend])
    for name, kind, ironwood in (("orchard", 3, False), ("ironwood", 4, True)):
        bundle(name, kind, -1, orchard_effects(1, ironwood=ironwood),
               orchard_auth([0xBB], ironwood=ironwood))
    bundle("coinbase", 1, COINBASE_DELTA, coinbase())
    bundle("coinbase-signals", 1, COINBASE_DELTA, coinbase([(2, 0x20), (9, 0x90)]))

    for name, kind, variant, delta, domain in (
        ("unknown-indexer", 99, 0, 500, b"test_unknown_efx"),
        ("unknown-keys", 99, 7, 5, b"test_supplied__"),
    ):
        fixtures[name] = transaction(
            [(kind, variant, delta)],
            [(kind, variant, h(domain, b"\x11"))],
            [(kind, variant, h(domain, b"\x22"))],
        )
    # Supplied digests are inputs to the envelope algorithm, not opaque-payload hashes
    # defined by ZIP 248. These domains reproduce the Rust tests' mock resolver.
    fixtures["multibyte-keys"] = transaction(
        [(300, 260, 5)],
        [(300, 260, h(b"test_effects_dgt", repeat(0xAA, 253)))],
        [(300, 260, h(b"test_auth_digest", repeat(0xBB, 253)))],
    )
    directional_output = (0x66, 0x55, 0x77, 0x88, 0x99)
    bundle("sapling-spend-only", 2, -1, sapling_effects([spend], []),
           sapling_auth([0xAA], [0xBB], []))
    bundle("sapling-output-only", 2, -1, sapling_effects([], [directional_output]),
           sapling_auth([], [], [0xCC]))
    bundle("transparent-input-only", 0, -1000,
           transparent_effects([(outpoint(1, 2), 3)], []), transparent_auth([b"\x61"]))
    bundle("transparent-output-only", 0, 1000,
           transparent_effects([], [(1000, b"\x51")]))
    fixtures["multi-bundle"] = transaction(
        [(0, 0, -1000), (2, 0, -1), (3, 0, 1), (5, 0, -1)],
        [
            (0, 0, transparent_effects(
                [(outpoint(1, 2), 3), (outpoint(3, 4), 5)],
                [(1000, b"\x51"), (2000, b"\x52\x53")])),
            (2, 0, sapling_effects(
                [spend, (0x12, 0x23, 0x45)],
                [directional_output, (0x66, 0x56, 0x77, 0x88, 0x99)])),
            (3, 0, orchard_effects(2)),
        ],
        [
            (0, 0, transparent_auth([b"\x61\x62", b"\x63"])),
            (2, 0, sapling_auth([0xAA, 0xAB], [0xBB, 0xBC], [0xCC, 0xCD])),
            (3, 0, orchard_auth([0xBB, 0xBC], proof_byte=0)),
        ],
    )
    no_input_txid = transaction([(5, 0, -500)])["txid"]
    fixtures["signature-no-inputs"] = signature_vectors(
        no_input_txid, [], [],
        [("sapling-binding", 2, b""), ("ironwood-binding", 4, b"")],
    )
    # Encoding-only S.1–S.7 vectors: use a fully specified transparent-only
    # envelope instead of the Rust mixed fixture's proptest-generated S.2.
    # The shielded contexts below do not assert bundle existence or validity.
    values, scripts, inputs, contexts = signature_contexts()
    reference_txid = transaction(
        [(0, 0, -3000), (5, 0, -500)],
        [(0, 0, transparent_effects(inputs, [(2500, b"")]))],
    )["txid"]
    fixtures["signature-encoding"] = signature_vectors(
        reference_txid, values, scripts, contexts
    )
    fixtures["signature-mixed"] = signature_vectors(
        mixed_signature_txid(), values, scripts, contexts
    )
    # Null-prevout regression fixture: no deltas, outputs, shielded bundles,
    # or lock/expiry heights. Sapling binding has an empty S.7 context.
    null_prevout_effects = transparent_effects(
        [(outpoint(0, 0xFFFFFFFF), 0xFFFFFFFF)], []
    )
    null_prevout_txid = transaction(
        effects=[(0, 0, null_prevout_effects)], expiry_height=0
    )["txid"]
    fixtures["signature-null-prevout"] = signature_vectors(
        null_prevout_txid, [7000], [b""], [("sapling-binding", 2, b"")]
    )
    return fixtures


# Literal expectations in transaction/tests.rs and transaction/bytes/tests.rs.
# The directional and multi-element Rust tests assemble preimages instead of
# spelling out hex literals; --json also prints their reproducible outputs.
EXPECTED = {
    "empty.txid": "f5c2c389316041cfaf3ea6b7ef9c81eb216f896ad8ac52d4e7db08b1a4dfd2ef",
    "empty.auth": "d3a128d379cd32a6ec49acb8e5da337ed38e80c068fa0e33e4baf2786867241a",
    "fee.txid": "c122b4de56d3d5b252a7f08b3e159b831f40aee146ce641578f284ed460ce45e",
    "transparent.effects-leaf": "ad5fc0c55d81cdeef97bf22ec4902a4f3687eb2122c4fb1016fa0888142e7c7a",
    "transparent.auth-leaf": "39c5b754b5ea79a3c9f982923b10240a128f7bd04e5c2a76c1dc4a857ea6b417",
    "transparent.txid": "5ec3fa5f36b308ea26bd0b3dbe5a1d9caf94e66c2ccdac05d0b1d51f925afe99",
    "transparent.auth": "77868f75aa62e6f7e0e9e736000bc9ab8483bd202ff4e6728bd4a99cc6ea0041",
    "sapling.effects-leaf": "16a3caaed6dfd7632ded63cb25e46c1d03ee5ac04839e47c402097dbde20e063",
    "sapling.auth-leaf": "5a94a38f38984169af8bf7379e580376b76ad791917dc46fcc92c893d738aca6",
    "sapling.spends": "c1402185efee34caedd8e93cb2194686cd7b1e4373499257c7b8a74f85e5f381",
    "sapling.txid": "11396ed32285bb9f42b2260ab213e12154d0087a9789aa21a7e8f9000c7ae323",
    "orchard.effects-leaf": "8e23f072161182cd7092de2a0946cc6a0f00fc6ba0b8e3aa8cb5cb69768bf082",
    "ironwood.effects-leaf": "03dd472b7bcb192019f7d53b7cea9441b41fb3addb703017671b41db790977b8",
    "orchard.auth-leaf": "8b1dd1f5eb913f7d065bea12e2e6fb55a0974286e0599b1cf1dccceaeb42cf66",
    "ironwood.auth-leaf": "83bd702b9532a4831b9d07b33efa6d7df6f9a0e34f188a89035d00a8c24f5a90",
    "orchard.txid": "16a9946d010da175cabb6530b10acca1dcdda5b06b3cbb3d5b875d9a05f4d832",
    "orchard.auth": "c2175c1e2aeba736e72f4a825a9208e04083959a1086fe5183e6cbf566024209",
    "ironwood.txid": "c501e5f85a08a8334000caa676a95cce885bfcbe9d3030d0b45b6011eea3d9af",
    "ironwood.auth": "57079939a115f14c962e5db9173f1a70b8655835343353d46ea0004b7a77e924",
    "coinbase.effects-leaf": "a0adf893950e0417b36dad17b792cd277b290e26065ad23f4ef523d1b7321beb",
    "coinbase.txid": "ffc21fc9295a9327feb4cb0df61b5dec60d86c4b5406bd0fccd6e23068d5cd97",
    "coinbase-signals.effects-leaf": "bed6bf7ec7a7404d88b97e77e7851278dfefc6b0b46da8d5c325919f7c28e26f",
    "coinbase-signals.txid": "b42c72631327dd0ecfa8693fb0779ee4f25a714e1f47b1abc3c6722d4cfa3798",
    "unknown-indexer.txid": "b1a4661808ea1b26b75a0ece31f05da78f413f0d6f675c805212294d0391f9f5",
    "unknown-indexer.auth": "63ffe5f3ffdecda1785d62fbcb0095b59c250c2916747f7bea373e0e9c4ea24e",
    "unknown-keys.txid": "8cd3f458c8286f3cf1c1cbda638a93d088f7f67f4afb5c6bf6e8466ba52782a5",
    "unknown-keys.auth": "3c5a403d2d8f734925f9a56a7a63049bfdc7b0d7673a1241556f268cb90be8e1",
}

# Python-generated outputs for the Rust preimage-only fixtures and for the
# encoding-only signature inputs. These are not additional Rust hex literals.
PREIMAGE_EXPECTED = {
    "multibyte-keys.txid": "3aebc6e631449253628c4ba994c530239d5fa817a5aa461cb325723b83bbe7e2",
    "multibyte-keys.auth": "232f0cd144b2c55d2c82c4b606175ae0112ee7fc08debaeaa7095f1c01f0b04d",
    "sapling-spend-only.txid": "29e7828e6f740bea08481a6f72de5c20b755845924fca45b82daad71fc136954",
    "sapling-spend-only.auth": "687e3af27cf0e631c16fd141f085c1c0e858dfa756b5d199d982641caf11b728",
    "sapling-output-only.txid": "0ff08b64de3c254fd6545f30d7e73baf97f1c72ee47e5b93a8353e3e25df9262",
    "sapling-output-only.auth": "ff39305034f480f5ee7a145fee3b5b590ab9d65ca0ed09f0dfe0b4227483aa53",
    "transparent-input-only.txid": "b69a012d76fb7aec173c378b5fb7c9a65e5f64144faad68159cac096fcb1a1c3",
    "transparent-input-only.auth": "4e04a439f3dc90ab8e1eefd7df9e8f3239a8b415276c8bb03dbd3743b5cdef01",
    "transparent-output-only.txid": "09e36aef49cf6abeaaa51568a267895f7a761d094b790064a1dc9c278efe0568",
    "transparent-output-only.auth": "d3a128d379cd32a6ec49acb8e5da337ed38e80c068fa0e33e4baf2786867241a",
    "multi-bundle.txid": "aba7bd8945474b135c0658b8c4b65a59b18de23338ea10cdf2f48d8f2778e880",
    "multi-bundle.auth": "1fe422a25a96ecdb839683316f76ef1bf73dd9c5f9e0465b653bd86f3ed0f215",
    "signature-no-inputs.sapling-binding": "3a45b4ca0592fc9f7b65151b4521f67cba6c7949408d3f547220acdaf892a3c7",
    "signature-no-inputs.ironwood-binding": "138d5de580d974f32ba38f358f9c708f45502fb1a575a7d23107e7a827dcf5a0",
    "signature-encoding.transparent-0": "22d8ac704f851ba2cc8d0caf20bc7ceca1be2845144d7439f9cc01c2034a78c6",
    "signature-encoding.transparent-1": "3fb9ffefff40d59a84b75b72dc901a2b915a6f244da45c0bfebcab7fc9777cce",
    "signature-encoding.sapling-spend-0": "fdc12e5bf180d241155e6fc1a986c912c4e1e495a5fab04a9b1ac9c43a77da5f",
    "signature-encoding.sapling-spend-1": "0c7ac35ae4c3875eea7349f9a1978fd4a4bf36508d7c44d03cff66008bfca214",
    "signature-encoding.sapling-binding": "c271d1792b1ea55d97b0a37b1b364d6e61c1b50e7fd0bf00ad5ec44dba8ca516",
    "signature-encoding.orchard-action-0": "8f0734ee9c376c6c8c22ce97cb6f5fc12675dd3f839b9c22476e83f445b0bd0c",
    "signature-encoding.orchard-action-1": "0ecbb444ab9074cc024b607f4277cebe816666d81c405401367a87b68cfa553a",
    "signature-encoding.orchard-binding": "10085a8c9eef603c5e9696bf77d4364d8070f6c85e9392f6450fedc060cdbe32",
    "signature-encoding.ironwood-action-0": "4feb7a351504953615fff6bfc7a5d92d739099f9b57273578caf29a05154de7d",
    "signature-encoding.ironwood-action-1": "4bd32b4675a73aa7eef273673362053bdfbd07d4ba5eb1faf2f146ba336a5462",
    "signature-encoding.ironwood-binding": "68121c9352f9bdedc6f30426c61b1c24708fd035699a608c031eae3ab511dce5",
}

# Existing Rust S.1–S.7 expectations, checked using the mixed fixture's S.2 input.
SIGNATURE_EXPECTED = {
    "transparent-0": "28ea9424aebc5a2b8f3e91dfd626800a44d0ba541d96ae5f49d120f30c451997",
    "transparent-1": "b9b9fce070690ba295903da4a2c96d3046015c8f1b80810bf1c457658653710b",
    "sapling-spend-0": "3e6d9bfdfb212d57d987cdb3b235508a61dff6e361b0702136279acc54297247",
    "sapling-spend-1": "422c06f73d8e60d35771609e7731669e23b2d99c6f6519a6d168a0fc4b4d22bf",
    "sapling-binding": "817699d5574c2dd819d4103e8626679042a71e10cfa4755f42ed9c8a7aa1e3bf",
    "orchard-action-0": "39a2c742e4c9094ea205d829bf5b100b95b0b0062c164f96d1462c0e48f1df09",
    "orchard-action-1": "b3464a5239316f9bc59b46e4b789e2305d0934ff9e2472eeb3e88f20d141cb4b",
    "orchard-binding": "bc924b0498f557165250d4cd25bac825dbd7c0ad0035b7e08f7d040a49bdfe61",
    "ironwood-action-0": "a58b5cbf4c754f28607d9eef163b3267a6ccbd19d45fd99f83a45d57ba99b041",
    "ironwood-action-1": "93a027d76328cfcb6ba91a7afc47f363bfea5cf45313ee0d8648136b5e639475",
    "ironwood-binding": "b3ec63e8304bab21214baa567eb617c409070e09dfef812503a5540c3488c3f6",
}

# Existing sighash.rs context_tests::v7_null_prevout_commits_input_amounts_and_scripts
# expectations; S.2 is recomputed from the explicit envelope, not supplied.
NULL_PREVOUT_EXPECTED = {
    "signature-null-prevout.txid-input": "35cb2b241ef0685d59ad40e7afb2f1fb0032a33daa4e7c7fdd5c4b26d69b587a",
    "signature-null-prevout.amounts": "159131ef4b3c5ecf0a3af9e77cf3413e82d1a8c7316456f76c31228a382420b6",
    "signature-null-prevout.scriptpubkeys": "7483749f88de7959e1b406eb5064410a2324b83bf1f51d17e1cb7e8b5c3038de",
    "signature-null-prevout.sapling-binding": "f55a13d94e5709c427ace0d9890f310f03571626a46e322e54cce0793db29ffa",
}


def check_expected(generated, expected):
    for name, wanted in expected.items():
        actual = generated[name]
        if actual != wanted:
            raise ValueError(f"{name}: expected {wanted}, generated {actual}")


def signature_fixture(txid_hex):
    """Diagnostic S.2 override; malformed inputs are rejected before hashing."""
    txid = bytes.fromhex(txid_hex)
    if len(txid) != HASH_SIZE:
        raise ValueError("signature txid must be exactly 32 bytes")
    values, scripts, _, contexts = signature_contexts()
    return signature_vectors(txid, values, scripts, contexts)


def checked_nodes(fixtures):
    """Check frozen answers without inspecting any consumer's source files."""
    expected = {
        **EXPECTED,
        **PREIMAGE_EXPECTED,
        **NULL_PREVOUT_EXPECTED,
        **{f"signature-mixed.{name}": digest
           for name, digest in SIGNATURE_EXPECTED.items()},
    }
    generated = {
        f"{fixture}.{node}": digest.hex()
        for fixture, nodes in fixtures.items() for node, digest in nodes.items()
    }
    check_expected(generated, expected)
    return [
        {"name": name, "digest": bytes.fromhex(digest)}
        for name, digest in sorted(generated.items())
    ]


def main():
    args = render_args()
    render_tv(
        args,
        "zcash_test_vectors/zip_0248",
        (("name", "&'static str"), ("digest", "[u8; 32]")),
        checked_nodes(generate()),
    )


if __name__ == "__main__":
    main()
