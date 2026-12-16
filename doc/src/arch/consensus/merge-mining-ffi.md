# Merge Mining Bridge — Monero ↔ DarkWow (JSON-RPC)

*The title and this page once described a C foreign-function interface. No `dwow_mm_*`
C API exists in this tree; the bridge is the JSON-RPC server documented here.*

> **Normative language (SHALL/MUST/SHOULD) per RFC 2119.**

This document specifies the formal contract between Monero (via P2Pool) and
DarkWow for merge mining. It follows the same FFI design principles as the
[Wallet FFI](../../dev/wallet-ffi.md): opaque handles, typed boundaries,
caller-provided buffers, NULL-safe, explicit error conventions. The merge
mining boundary is a foreign function interface between two independent type
systems — Monero's Keccak-based cryptography and DarkWow's Poseidon-based
capability model.

It SHALL be read together with:
- [Type System Specification](../type-system.md) — type distinction principle (§2), bytes round-trip forbidden (§2.2), error barbs (§4)
- [Consensus & Coinbase](../consensus-coinbase.md) — block production, plaintext coinbase, emission schedule
- [Consensus](consensus.md) — 7-phase block validation, PoWRewardV1 nullifier claim
- [Uncle Merkle Consensus](uncle_merkle.md) — uncle inclusion, pin rewards
- [Linear Blockchain Architecture](linear_blockchain.md) — BlockHeader, PowSource enum
- [Wallet FFI](../../dev/wallet-ffi.md) — the proven FFI design template

## 1. Design Principles

The merge mining FFI SHALL follow the same type discipline as the wallet FFI,
grounded in the DarkWow type system.

### 1.1 Type Distinction

Per [type-system.md §2](../type-system.md), Monero types MUST be distinct
DarkWow newtypes. `MoneroBlockHash` IS NOT `[u8; 32]` just as `Nullifier` IS NOT
`[u8; 32]`. No Monero hash SHALL cross the FFI boundary without validation into
a typed wrapper.

### 1.2 Bytes Round-Trip Forbidden

Per [type-system.md §2.2](../type-system.md), no type SHALL be converted to
`[u8; 32]` and back across the module boundary. The merge mining FFI is a module
boundary between Monero and DarkWow — raw `seed_hash` bytes crossing MUST be
validated into a `RandomXKey` newtype. Raw `aux_hash` bytes MUST be validated
into a `JobId` newtype. Raw merkle proof elements MUST be validated into
`MoneroHash` newtypes.

### 1.3 Error Barbs

Per [type-system.md §4](../type-system.md), merge mining failures MUST be
distinct typed errors. The caller SHALL be able to distinguish "invalid seed
hash" from "merkle proof verification failed" from "stale template."

**Implemented.** `bin/dwowd/src/error.rs` defines `RpcError` variants with
unique numeric codes (-32324..-32343) for each parameter validation failure.
Submission outcomes use distinct status strings ("accepted" / "rejected" /
"stale") per P2Pool's expected response format (§6.2).

### 1.4 No C FFI — the bridge is JSON-RPC

There is **no `dwow_mm_*` C API and no opaque-handle boundary** in this tree. Merge
mining is a JSON-RPC server (`bin/dwowd/src/rpc/mm_rpc.rs:94-96`), and the templates,
submissions and errors are JSON values. The FFI design that this section used to
describe was never implemented; the RPC methods in §9 are the real interface.

### 1.5 Determinism

The merge mining FFI SHALL be a deterministic function of its inputs. Given
identical Monero block data and DarkWow chain state, identical DarkWow blocks
SHALL be produced. The RandomX key derivation from seed_hash SHALL be
deterministic. The merkle proof verification SHALL be a pure function.

## 2. Type System — Monero ↔ DarkWow Mapping

### 2.1 Monero Types (Imported via P2Pool)

| Monero Type | Wire Format | DarkWow Newtype | Validation |
|------------|-------------|----------------|------------|
| `monero::Hash` | 32 bytes (Keccak-256) | `MoneroHash` | Length=32, non-zero |
| `seed_hash` | 32 bytes (RandomX VM key) | `RandomXKey` | Length=32, non-zero |
| `aux_hash` (job ID) | 32 bytes (blake3 of template) | `JobId` | Non-zero, registered in job table |
| `monero::Block` | Variable (consensus-encoded) | `monero::Block` | Consensus-decode succeeds |
| `MerkleProof` | branch: Vec<32B>, path: u32 | `MerkleProof` | Branch length < 32 (`MerkleProof::try_construct`); no non-zero path requirement. Both the coinbase Merkle proof and the aux-chain merge-mining proof additionally require `check_coinbase_path()` — `path_bitmap == 0` (coinbase/aux job is the leftmost leaf) |
| `coinbase_tx` | Variable (prefix + extra) | `FixedByteArray` | Extra field contains MM tag |
| `FixedByteArray` | ≤60 bytes | Validated at construction | Exact length match |
| `PowData` | Monero-specific struct | `PowSource::Monero(MoneroPowData)` | All fields non-default |

### 2.2 DarkWow Types (Constructed from Template)

| DarkWow Type | Constructed From | Validation |
|-------------|-----------------|------------|
| `BlockHeader` | Template + submitted PoW data | Height continuity, previous hash, merkle root |
| `Transaction` (coinbase) | `contract_calls: [PoWRewardV1]` | Coinbase MUST be first tx |
| `CoinbaseTransaction` | Plaintext PoWRewardV1 call | No ZK proof and no public inputs (`transaction.rs:241-244`); nullifier non-zero |
| `Block` | Header + transactions + uncle merkle | `pow_source == Monero(MoneroPowData)` |
| `UncleBlock` | Competing blocks at same height | Depth ≤ MAX_UNCLE_DEPTH |

### 2.3 PowSource Bridging

The `PowSource` enum in `BlockHeader` carries the Monero-side proof:

```
PowSource::Monero(MoneroPowData {
    header: BlockHeader,              // Monero block header
    randomx_key: FixedByteArray,      // RandomX VM key
    transaction_count: u16,           // Monero tx count
    merkle_root: monero::Hash,        // Monero tx merkle root
    coinbase_merkle_proof: MerkleProof, // Proof coinbase is in tx tree
    coinbase_tx_hasher: Keccak,       // Incomplete Keccak state (tiny_keccak::Keccak)
    coinbase_tx_extra: RawExtraField, // Coinbase extra field
    aux_chain_merkle_proof: MerkleProof, // Proof aux_hash is in aux chain
})
```

`PowSource::Monero` blocks SHALL skip native RandomX PoW verification and
instead verify the Monero merkle proof. This is the ONLY difference between
merge-mined and native-mined blocks — all other validation (Phase 0 structural
through Phase 6 SMT update) is identical.

## 3. P2Pool Bridge Protocol (mm_rpc)

The P2Pool merge mining protocol is specified at
<https://github.com/SChernykh/p2pool/blob/master/docs/MERGE_MINING.md>.
DarkWow implements three RPC methods as the aux chain server.

### 3.1 mm_get_chain_id — Chain Identity

```
Request:  {"method": "merge_mining_get_chain_id", "params": []}
Response: {"result": {"chain_id": "<hex>"}}
```

The chain ID SHALL be the blake3 hash of the genesis block. It identifies
the DarkWow chain to P2Pool and SHALL be consistent across all nodes on
the same network.

**Current implementation differs.** `mm_get_chain_id` computes
`blake3(genesis_hash || "testnet" || 0u32.to_le_bytes())` (`bin/dwowd/src/rpc/mm_rpc.rs:129-149`)
and returns `{"result": {"chain_id": "<hex>"}}`, not the blake3 hash of the
genesis block alone. The sibling document [Monero Merge Mining](../monero-merge-mining.md)
documents the same code formula. The requirement above is not met by current code;
this is recorded as a gap rather than resolved by rewriting the requirement.

### 3.2 mm_get_aux_block — Template Request

```
Request:  {"method": "merge_mining_get_aux_block", "params": {
    "address": "<wallet>",  // Ignored — dwowd mines to its declared key
    "aux_hash": "<hex>",    // Monero block hash being mined (dedup key)
    "height": <u64>,        // Monero block height (informational)
    "prev_id": "<hex>"      // Monero previous block hash (informational)
}}
Response: {"result": {
    "aux_blob": "",          // Always empty
    "aux_diff": <u64>,       // DarkWow difficulty target
    "aux_hash": "<hex>"      // Generated job ID = blake3(prev || height || merkle || ts)
}}
```

The `aux_hash` input SHALL be stored in a job table keyed by the hex string.
Duplicate requests with the same `aux_hash` SHALL return an empty response
(p2pool re-polls with the same block hash). The `job_id` SHALL be
deterministic — recomputable from template contents.

**Current code does not meet the duplicate-suppression requirement.**
`mm_get_aux_block` converts the incoming `aux_hash` to `aux_job_id` and checks
`mm_jobs.contains_key(&aux_job_id)` (`bin/dwowd/src/rpc/mm_rpc.rs:175-197`), but
the table insert stores the generated template `job_id`
(`mm_rpc.rs:338-345,365-366`), not `aux_job_id`. A repeat request with the same
incoming `aux_hash` therefore does not find a stored entry. The requirement stands;
the storage key or protocol must be fixed.

### 3.3 mm_submit_solution — Solution Submission

```
Request:  {"method": "merge_mining_submit_solution", "params": {
    "aux_hash": "<hex job id>",
    "aux_blob": "<empty hex>",
    "blob": "<hex Monero block>",
    "merkle_proof": ["<hex32>", ...],
    "path": <u32>,
    "seed_hash": "<hex32>"
}}
Response: {"result": {"status": "accepted"}}
                       {"status": "rejected"}
                       {"status": "stale"}
                       {"status": "error", "message": "..."}
```

The submission SHALL be validated in the following order. Each step SHALL
fail fast — if any step fails, subsequent steps SHALL NOT execute.

1. **Structural validation** — JSON types, hex encoding, parameter presence
2. **Job registration** — `job_id` MUST be in the job table
3. **Duplicate detection** — `job_id` MUST NOT be in the submitted set
4. **Monero block deserialization** — `blob` MUST consensus-decode
5. **Merkle proof construction** — branch length MUST be < 32
6. **Merge mining tag extraction** — Monero coinbase tx_extra MUST contain
   exactly one `MergeMining(depth, hash)` tag
7. **Aux merkle proof verification** — `calculate_root(job_id) == extracted_root`
8. **MoneroPowData construction** — MUST succeed
9. **Coinbase merkle root validation** — `is_coinbase_valid_merkle_root()` MUST
   return true; coinbase MUST be leftmost leaf (`path_bitmap == 0`)
10. **Rate limiting** — `now - last_block_time >= min_block_interval`
11. **Block acceptance** — `accept_block()` through the standard path
12. **Broadcast** — `broadcast_block()` to P2P peers (HAZID H-C2 fix)

On acceptance, the block SHALL be broadcast to all P2P peers (HAZID H-C2,
fixed). On rejection, a "rejected" status SHALL be returned. On rate-limit
violation, a "stale" status SHALL be returned.

## 4. Template Lifecycle

### 4.1 Creation

A template SHALL be created fresh on each `mm_get_aux_block` call. The template
includes:
- Plaintext coinbase (PoWRewardV1 call — no ZK proof)
- Selected mempool transactions (fee-descending, gas-capped)
- Uncle blocks from competing block storage
- Transaction `merkle_root` (computed over the template transactions, before coinbase insertion) and `uncles`; `LinearBlockTemplate` has no commitment, nullifier or uncle-root fields

### 4.2 Caching

The template is cached in `MiningState.active_template: Mutex<Option<ActiveTemplate>>`
(`bin/dwowd/src/lib.rs:228-280`), where `ActiveTemplate` holds the template, its
height, `recipient_config`, and publication `generation`. It is written only via
`MiningState::store_template` (`lib.rs:317-341`), which increments
`template_generation` and replaces the value atomically to prevent torn reads.
The active template is replaced when a new template is published — stratum login,
`mm_get_aux_block`, and post-accept template regeneration in the submit paths. It
is not explicitly invalidated on mempool changes or competing-block arrival.

### 4.3 Versioning

The job ID SHALL be a deterministic function of template contents:
`job_id = blake3(previous_hash || height || merkle_root || timestamp)`.
A submission with a job ID that does not match the cached template SHALL
be rejected. This prevents replay attacks and stale submissions.

### 4.4 Job Table Eviction

The job table SHALL use FIFO eviction, not clear-all. When the table reaches
capacity (MAX_MM_JOBS = 100), the oldest entry SHALL be evicted, not all
entries (HAZID H-M11 fix). The submitted set SHALL use the same FIFO policy
with MAX_MM_SUBMITTED = 1000.

### 4.5 Competing Block Handling

Competing blocks SHALL NOT be consumed before template generation. The
validate-then-mutate pattern SHALL apply: `generate_linear_block_template()`
(which includes plaintext coinbase construction) SHALL succeed before
`take_competing_blocks()` is called (HAZID findings #4, #5 fix).

**Current code does not meet this ordering.** Both template paths — stratum login
(`bin/dwowd/src/rpc/stratum.rs:193-225`) and `mm_get_aux_block`
(`bin/dwowd/src/rpc/mm_rpc.rs:293-330`) — call `take_competing_blocks(latest_height)`
before generating the template, because the uncle set is an input to template
construction. On generation failure they restore the taken blocks at the height the
take used via `restore_competing_blocks(take_height, ...)`
(`src/linear/src/chain_state.rs:945-948`, OBL-C42). The no-loss requirement is met
by take-then-restore; generate-before-take remains unmet.

## 5. Block Reconstruction

### 5.1 Monero → DarkWow Translation

From the submitted Monero block data, the DarkWow block SHALL be reconstructed
as follows:

1. **Block header**: From the cached template, with `pow_source` set to
   `PowSource::Monero(MoneroPowData)` and `randomx_key` from the submitted
   `seed_hash` (validated as `RandomXKey`).

2. **Coinbase transaction**: From the template's pre-computed plaintext
   coinbase (PoWRewardV1 contract call — no ZK proof), assembled as
   `transactions[0]`.

3. **Mempool transactions**: From the template's selected mempool transactions,
   appended after the coinbase.

4. **Merkle root**: Recomputed over all transactions using blake3 binary
   Merkle tree (NOT Monero's Keccak tree hash — the two chains use
   different hash functions).

5. **Header roots**: `uncle_merkle_root`, `commitment_merkle_root` and `nullifier_root` are hardcoded to `[0u8; 32]`; `LinearBlockTemplate` carries no uncle-root, commitment-root or nullifier-root field.

### 5.2 PoW Verification

Merge-mined blocks SHALL skip native RandomX PoW verification (Stage 1
in `accept_block()`). The Monero-side receipts are:

1. The aux-chain Merkle proof — `extract_aux_merkle_root` reads the
   `MergeMining` aux Merkle root from the coinbase `tx_extra`, and
   `aux_chain_merkle_proof` proves the job ID/aux hash is a leaf under that
   root; it must also be the leftmost path (`check_coinbase_path()`,
   `path_bitmap == 0`).
2. The coinbase Merkle proof — `is_coinbase_valid_merkle_root()` computes the
   coinbase transaction hash and proves it is the leftmost leaf of the Monero
   block's transaction Merkle tree rooted at `MoneroPowData.merkle_root`.
3. The Monero consensus — the Monero block's own header PoW (RandomX over the
   Monero block header) is not checked locally; admission asks `monerod` when
   `monerod_url` is configured (see below).

These three checks do **not** provide equivalent security to native RandomX
verification. `src/linear/src/validation.rs:97-110` records what they establish: the
receipts prove coinbase-inclusion in *some serialized* block, not that the Monero block
is real or on the Monero chain. The block's own Monero PoW is never checked here.

**Admission is fail-closed.** A merge-mined block with no `monerod_url` configured is
refused unless the operator sets `accept_unverified_merge_blocks = true`
(`block_acceptor.rs:298-312`; default false). The admission policy, when configured,
asks monerod to confirm the block hash at `monero_min_confirmations` depth; it is
node-local and never consensus.

### 5.3 Block Acceptance

After reconstruction, the block SHALL enter the standard acceptance path
(`accept_block()`), which performs, in this order:
- Phase 0: Structural validation (coinbase at transactions[0])
- Genesis pin (height 1) and uncle checks
- Proof of token balance (mass balance equation)
- Stage-1 PoW: native RandomX hash/target, or for merge-mined blocks the Monero coinbase proof, aux binding, and node-local `monerod` admission policy (refuse when no `monerod_url` is configured and the unverified opt-out is not set)
- L2 witness verification (ZK proofs + signatures for non-coinbase txs)
- Host reward/pin/note bindings
- Reorg detection (`detect_reorg`)
- WASM execution (`execute_block`: pow_reward_v1, cumulative supply chain)
- `connect_block`: height/duplicate guard, `check_block_header` (Stage-2 target, previous and merkle validation), timestamp check, finality conflict, uncle split/maturity/nullifier reconciliation/replay, and atomic commit

The block SHALL then be broadcast to P2P peers via `broadcast_block()`.

## 6. Error Model

### 6.1 Error Codes

Merge mining errors SHALL be distinct typed errors per [type-system.md §4](../type-system.md).
All error codes are implemented in `bin/dwowd/src/error.rs` (enum `RpcError`).

| Error Barb | Error Code | Condition | Status |
|-----------|-----------|-----------|--------|
| `↓bad-input` | -32324..-32341 | Parameter validation (missing, wrong type, invalid hex, wrong length) | Implemented |
| `↓bad-proof` | -32342..-32343 | Merkle proof construction/verification failed | Implemented |
| `↓bad-nullifier` | — | Duplicate job submission | Status response "rejected" |
| `↓double-spend` | — | Job already submitted (same job_id) | Status response "rejected" |
| `↓rate-limit` | — | Submission within min_block_interval | Status response "stale" |
| `↓bad-proof` | — | accept_block() rejected the reconstructed block | Status response "rejected" |
| `↓db-fail` | -32350 | Node not synced | Implemented |
| `↓db-fail` | -32350 | Node not synced |

### 6.2 Response Format

Two response patterns SHALL be used:

1. **JSON-RPC error** (`server_error(code, id, msg)`): For parameter validation
   failures and internal errors before submission processing.

2. **Status response** (`{"status": "accepted"|"rejected"|"stale"}`):
   For submission outcomes and post-validation failures. This SHALL match
   P2Pool's expected response format.

### 6.3 Error Retrieval

There is no persistent "last error" handle. A JSON-RPC failure returns the standard
JSON-RPC error object (code and message) in the response; nothing is stored for later
retrieval.

## 7. Security Model

### 7.1 What P2Pool Can Do

P2Pool acts as a bridge between Monero and DarkWow. It:
- Requests DarkWow block templates to embed in Monero coinbase tx_extra
- Submits Monero blocks containing valid RandomX PoW with embedded aux_hash
- Provides merkle proofs that the aux_hash is in the Monero coinbase tree

### 7.2 What P2Pool Cannot Do

P2Pool cannot:
- Produce a valid DarkWow block without valid Monero PoW (merkle proof binds to Monero coinbase)
- Double-submit the same job (job table dedup)
- Replay a stale job (job ID verification against cached template)
- Modify DarkWow consensus rules (accept_block runs identically for merge-mined and native blocks)
- Access DarkWow private keys (the plaintext coinbase is pre-built by dwowd)

### 7.3 What DarkWow Guarantees

DarkWow guarantees:
- Every merge-mined block carries a PoWRewardV1 (`0x05`) coinbase, checked in the clear by the WASM entrypoint — no ZK circuit is involved
- The PoWRewardV1 nullifier claim is verified identically for merge-mined and native blocks
- Cumulative supply chain integrity is maintained (S_H = S_{H-1} + C_H)
- Uncle merkle consensus applies equally to merge-mined blocks
- After acceptance, the merge-mined block is broadcast to all P2P peers

## 8. Architecture

```
┌──────────┐     stratum      ┌──────────┐     mm_rpc (JSON-RPC)     ┌──────────┐
│  xmrig   │◄───────────────►│  p2pool  │◄────────────────────────►│  dwowd   │
│          │   mining jobs    │          │   get_chain_id             │          │
│  Monero  │   share submit   │  Bridge  │   get_aux_block            │  DarkWow │
│  PoW     │                  │          │   submit_solution          │  Chain   │
└──────────┘                  └────┬─────┘                           └────┬─────┘
                                   │                                     │
                                   │  Monero RPC                    ┌────▼─────┐
                                   └───────────────────────────────►│ monerod  │
                                      get_block, get_height         │  Node    │
                                                                    └──────────┘

Monero Type System                  Bridge (P2Pool)                 DarkWow Type System
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
monero::Hash (Keccak-256) ──────►  hex-encoded  ──────►  MoneroHash newtype
seed_hash (32 bytes)      ──────►  hex-encoded  ──────►  RandomXKey newtype
monero::Block              ──────►  hex-encoded  ──────►  MoneroPowData
MerkleProof (branch+path)  ──────►  JSON array   ──────►  MoneroMerkleProof
                             ▲                             │
                             │    FFI Boundary              │
                             │    All types validated       │
                             │    before crossing           │
                             └─────────────────────────────┘
```

## 9. API Reference

The interface is JSON-RPC (`bin/dwowd/src/rpc/mm_rpc.rs:94-96`); there is no C API.

| Method | Purpose |
|--------|---------|
| `merge_mining_get_chain_id` | Chain id (current code: `blake3(genesis_hash \|\| "testnet" \|\| 0u32.to_le_bytes())`, §3.1 requirement differs) |
| `merge_mining_get_aux_block` | Request a template for the given aux hash; the response carries `aux_hash` (job id) and the template |
| `merge_mining_submit_solution` | Submit a solved solution; returns `{"status": "accepted"|"rejected"|"stale"}` |

Template caching, job-table eviction and the submitted-job set are internal to the server;
there are no `job_count`/`submitted_count`/`last_error` calls.

## 10. Verification

### 10.1 Spec Consistency

```bash
grep -c "SHALL\|MUST" doc/src/arch/consensus/merge-mining-ffi.md
```

### 10.2 Pipeline Test

```bash
./contrib/docker/darkwow-testnet/test_pipeline.sh --mode merge --with-wallet 2 --fresh
```

### 10.3 Cross-Reference

- [Type System Specification](../type-system.md) — §2, §2.2, §4, §8.1, §8.2
- [Consensus & Coinbase](../consensus-coinbase.md) — §1, §2, §4
- [Consensus](consensus.md) — §PoWRewardV1 Nullifier Claim
- [Uncle Merkle Consensus](uncle_merkle.md) — §Uncle Generation, §Reward Distribution
- [Linear Blockchain Architecture](linear_blockchain.md) — §BlockHeader, §PowSource
- [Wallet FFI](../../dev/wallet-ffi.md) — Design template and patterns
- [Merge Mining Architecture](../merge-mining.md) — Docker setup, operator guide
- [Monero Merge Mining](../monero-merge-mining.md) — Protocol details, 292-byte blob
