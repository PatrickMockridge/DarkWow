# ZK Opcode Status

## Overview

This document tracks the *claimed* verification status of all **31 zkVM opcodes**,
**10 gadget files**, and **165 contract ZK circuits** under `src/contract/*/proof/` — across **31** contracts carrying a `proof/` directory (34 contract directories in all). The Orchard-class gate walks **177**, adding `proofs/core/` 10 and `bin/darkirc/proof/` 2; both counts are derived by `scripts/check-doc-canonical-counts.sh`, and the canonical table is in `proofs/README.md`.

Read it with the corrections in `arch/zk/opcodes.md`: the Orchard-class audit is a gate over the 177 `.zk` sources, not a Lean proof of the deployed circuits — `proofs/lean/src/DarkFi/Circuits/` now holds `InstanceDerivation.lean` (the statement model and theorems) and witness/input structures in `Token.lean`/`Bridge.lean`, while generated `Transcribed.lean`/`CircuitIndex.lean` carry the per-circuit verdicts — and several opcode "SOUND" rows rest on assumptions enumerated in `proofs/lean/src/DarkFi/Axioms.lean`.

Build with `scripts/lean-build.sh build DarkFi Transcribed CircuitIndex` from the repository root (a bare `lake build` compiles nothing; direct `lake` is not permitted). Run `python3 script/check_lean_axioms.py` for the assumption boundary.

## Layer 1: Opcode Verification Status

### EC Operations

| Opcode | Code | Status | Notes |
|--------|------|--------|-------|
| `ec_add` | 0x01 | ✅ SOUND | **Complete** addition — `EccChip::add` constrains distinct-x, doubling and identity cases (`halo2_gadgets/src/ecc/chip/add.rs:79-173`) |
| `ec_mul` | 0x02 | ✅ SOUND | Fixed-base, base is compile-time CONSTANT |
| `ec_mul_base` | 0x03 | ✅ SOUND | Fixed-base, Base scalar, CONSTANT base |
| `ec_mul_short` | 0x04 | ✅ SOUND | Fixed-base, 64-bit scalar, CONSTANT base |
| `ec_mul_var_base` | 0x05 | ⚠️ PROVER-CHOSEN | Base is witness — circuits MUST add binding constraints |
| `ec_get_x` | 0x08 | ✅ Correct | X-coordinate extraction |
| `ec_get_y` | 0x09 | ✅ Correct | Y-coordinate extraction |
| `constrain_equal_point` | 0xe1 | ✅ Correct | Point equality via permutation |

### Hash Operations

| Opcode | Code | Status | Notes |
|--------|------|--------|-------|
| `poseidon_hash` | 0x10 | ✅ Deterministic | P128Pow5T3: width 3, rate 2, capacity 1; 1..24 inputs |
| `merkle_root` | 0x20 | ✅ SOUND | Orchard Sinsemilla, depth=32, inclusion soundness |
| `sparse_merkle_root` | 0x21 | ✅ SOUND | Poseidon SMT, depth=255 (`SMT_FP_DEPTH`), membership soundness |
| `set_membership` | 0x59 | ✅ SOUND | root is `constrain_instance`'d internally |

### Field Arithmetic

| Opcode | Code | Status | Notes |
|--------|------|--------|-------|
| `base_add` | 0x30 | ✅ SOUND | No wraparound for bounded inputs (sum < 2^65 ≪ p) |
| `base_mul` | 0x31 | ✅ SOUND | No wraparound for bounded inputs (product < 2^128 ≪ p) |
| `base_sub` | 0x32 | ✅ SOUND | Correct mod p |
| `base_div` | 0x58 | ✅ SOUND, 2 assumptions | `a·b^(p−2)`; loop and inverse proved in `BaseDivGadget.lean`; 331 mul gates; `b=0` gives 0 with no prover choice |
| `witness_base` | 0x40 | ✅ Correct | Constrained by constant from literal heap |

### Comparison & Boolean Gadgets

| Opcode | Code | Returns | Status | Notes |
|--------|------|---------|--------|-------|
| `range_check` | 0x50 | No | ✅ SOUND | Running-sum decomposition, 64 and 253-bit |
| `less_than_strict` | 0x51 | No | ✅ SOUND | Constrain-only, recommended for assertion checks |
| `less_than_loose` | 0x52 | No | ⚠️ LOOSE | Remaining bits not enforced; constrains lower bits only |
| `bool_check` | 0x53 | No | ✅ SOUND | Polynomial product: (v-0)(v-1)=0 → v∈{0,1} |
| `is_equal_base` | 0x54 | Yes | ✅ FIXED | delta_invert constrained — purity constraint applied (0f69cd89) |
| `less_than_or_equal` | 0x55 | Yes | ✅ SOUND | Proved: `Gadgets.less_than_or_equal_sound` |
| `not_base` | 0x56 | Yes | ✅ SOUND | Proved: `Comparison.not_base_correct` (added 2026-09-24) — `out = 1 - a` for `a ∈ {0,1}`, with the booleanness from `boolcheck_sound` |
| `base_lt_strict` | 0x57 | Yes | ✅ SOUND | Proved: `Comparison.base_lt_strict_sound` |
| `cond_select` | 0x60 | Yes | ✅ SOUND | cond∈{0,1} → output = if cond then a else b |
| `zero_cond` | 0x61 | Yes | ✅ SOUND | Used in BurnV1 for dummy zero-value inputs |
| `is_not_equal` | 0x62 | Yes | ✅ **FULLY PURE** | All 4 constraints; all witnesses fully determined |

### Constraints

| Opcode | Code | Status |
|--------|------|--------|
| `constrain_equal_base` | 0xe0 | ✅ Correct (permutation) |
| `constrain_instance` | 0xf0 | ✅ Correct (instance column) |
| `debug` | 0xff | No constraints |

## Layer 2: Orchard-Class Circuit Audit

The **Zcash Orchard bug** (May 2024, discovered by AI-assisted audit) was an under-constrained
EC base point that enabled unlimited minting for ~4 years. The vulnerability class: **any
`constrain_instance` without an in-circuit derivation constraint is a potential exploit.**

All 165 contract circuits — 177 by the gate's own walk — were audited for this pattern, and the audit is a gate that **passes** (0 unclassified; 2026-10-18, re-measured 2026-10-22):

Per-group circuit counts are not maintained here — they drifted (the old table summed to 139 and
omitted Box, Purse and MultiSig); all 165 contract circuits / 177 gate-walked sources are classified
by `scripts/check-circuit-instance-derivation.sh`, which reports 0 unclassified. Its output is the
census; quote the command rather than a copied table.

**Result**: 1 vulnerability found and fixed. All circuits pass.

## Layer 3: Cross-Cutting Theorems

| Theorem | Status |
|---------|--------|
| Pedersen additive homomorphism | ✅ VERIFIED (`Pedersen.pedersen_additive_homomorphism`) |
| Value conservation (no modular wraparound) | ✅ VERIFIED (`CrossCutting.value_conservation_no_wraparound`) |
| Nullifier determinism | ❌ NOT MODELLED |
| Signature binding (H2 fix) | ❌ NOT MODELLED |
| Merkle inclusion soundness | ❌ NOT MODELLED |
| Zero-cond soundness | ❌ NOT MODELLED |

## Bugs Found and Fixed

| ID | Bug | Severity | Circuit | Status |
|----|-----|----------|---------|--------|
| C1 | `mint_public` unconstrained | CRITICAL | PN IssueV1 | FIXED — `poseidon_hash(backing_secret)` constraint added |
| C2 | FeeV1 no value constraint | CRITICAL | NT Fee_V3 | FIXED — `output + fee == input` constraint |
| C4 | TransferV1 no value conservation | CRITICAL | NT TransferV1 | FIXED — Pedersen sum equality check |
| H2 | Independent commitment/signature secrets | HIGH | Both BurnV1 (NT) / RevokeV1 (PN) | FIXED — `sig_secret = poseidon_hash(spend_secret, nullifier)` |
| H3 | BearerBond no issuer check | HIGH | BB IssueStakeV1 | FIXED — `issuer_contract` comparison |
| IsEqualBase | delta_invert unconstrained | LOW | zkVM 0x54 | **FIXED** — purity constraint `s_is_eq * out * (delta_invert - one) = 0` (`is_equal.rs:84-89`), commit `0f69cd89` |

## References

- [Opcodes and Formal Verification](opcodes.md) — Full proof architecture and Lean 4 project structure
- [Field Arithmetic](field_arithmetic.md) — ZK field arithmetic fundamentals
- [ZK Verification](zk_verification.md) — Host-level ZK proof verification
- [Proofs README](../../../../proofs/lean/README.md) — How to run the verification suite
