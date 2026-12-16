# Chain Architecture — Implementation

> For the theoretical uncle-merkle consensus design, see
> [linear_blockchain.md](linear_blockchain.md).

## Production Patterns

The architecture follows tried-and-tested patterns from production blockchains:

| Pattern | Source | Where Used |
|---------|--------|------------|
| Single chain state | Bitcoin Core `CChainState` | `src/linear/src/chain_state.rs` |
| Two-stage PoW | Bitcoin Core `CheckBlockHeader` / `ContextualCheckBlockHeader` | `src/linear/src/validation.rs` |
| IBD-derived sync | Bitcoin Core `IsInitialBlockDownload` | `bin/dwowd/src/task/consensus_linear.rs` — `consensus_linear_init_task` pull loop + caught-up gate |
| Built-in miner | Bitcoin Core `-gen`, Geth `--mine` | `bin/dwowd/src/lib.rs` `miner_task()` |
| Uncle-merkle proofs | Polkadot BABE/GRANDPA parachain inclusion | `src/linear/src/validation.rs` `check_uncles()` |
| Binary wire protocol | Bitcoin Core `CDataStream` | `dwow_serial` derive macros |

## Architecture Overview

```
                    ┌─────────────────────────────┐
                    │         Dwowd               │
                    │  (daemon lifecycle)          │
                    │  dnet_task, rpc_task,        │
                    │  consensus_task, miner_task  │
                    └──────────┬──────────────────┘
                               │
                    ┌──────────▼──────────────────┐
                    │        DwowNode              │
                    │  chain_state  ──► CChainState │
                    │  mempool                     │
                    │  p2p_handler                 │
                    │  registry                    │
                    │  rpc_state    ──► RpcState   │
                    │  mining_state ──► MiningState│
                    └──────────────────────────────┘
```

### CChainState — Single Authoritative State

One instance per node. No dual caches. No diverged height/target/VM state.

```
CChainState {
    store: Arc<LinearStore>,        // sled persistence (12 trees: blocks, transactions,
                                    //   contracts, uncles, consensus, commitment_set, nullifiers,
                                    //   supply_chain, block_targets, contract_risk,
                                    //   contracts_undo, uncles_by_height)
    supply_chain: CumulativeSupplyChain, // Pedersen chain S_H = S_{H-1} + C_H + TOTAL_SUPPLY
    consensus: Mutex<PoWConsensus>, // difficulty adjustment
    finality_config: FinalityConfig,// Caribina/Monero finality anchors
    fee_window: Option<FeeWindowState>, // adaptive fee-window state (SPEC-4)
    contract_risk_tracker: Mutex<ContractRiskTracker>, // per-contract dynamic risk (FI-RISK-3)
    height: AtomicU64,              // O(1) cached tip height
    vm_cache: Mutex<HashMap>,       // RandomX VM pool (keyed by randomx_key)
    cache_pool: Mutex<HashMap>,     // RandomXCache pool (256 MB, Arc-shared)
    commitment_set: Mutex<BTreeMap>,// Commitment → creation_height
    nullifier_set: Mutex<BTreeMap>, // claim Nullifier → creation_height
    spent_nullifiers: Mutex<BTreeSet>, // spend nullifiers (double-spend prevention)
    block_anchor_tree: Arc<Mutex<MerkleTree>>, // depth-32 anchor tree (Orchard standard)
    competing_blocks: Mutex<BTreeMap>, // height → Vec<Block> (uncle candidates)
    competing_seen: Mutex<HashSet>,   // blake3 dedup hashes
    connect_lock: Mutex<()>,        // serializes connect_block entry
    apply_lock: Mutex<()>,          // outermost: held across WASM execution + commit and across whole reorgs (OBL-C269)
    reorg_lock: Mutex<()>,          // serializes disconnect + reconnect; lock order apply_lock -> reorg_lock -> connect_lock
    tip_hash: Mutex<Option<(BlockHeight, blake3::Hash)>>, // cached tip hash (GetTip)
    genesis_hash: OnceLock<blake3::Hash>, // cached genesis hash
}
```

Single insertion path: `connect_block()` returns `BlockConnectOutcome` with
four variants — canonical extension (`CanonicalExtension{new_height}`),
competing block storage (`CompetingStored`), uncle chain extension
(`UncleExtended`), and already-known block (`AlreadyKnown`). Used by genesis,
sync, broadcast, miner RPC, stratum, and merge mining. All callers MUST match
on the outcome — `mark_mined` is only permitted on `CanonicalExtension` (per
`type-system.md` §4.1, §7 invariant 6). Reorg detection is a separate
pre-connect step: `detect_reorg` returns `ReorgSignal::{Heavier{fork_height,
competing_block}, Lighter, None}`.

**Cache restoration on restart:** On node startup, `commitment_set` and
`nullifier_set` are rebuilt from the `commitment_set` and `nullifiers` sled
trees, preventing duplicate commitment/nullifier acceptance after a crash
restart. The `competing_blocks` and
`competing_seen` caches are NOT restored (in-flight state that is invalidated
by a restart).

This paragraph, and the `CChainState` diagram above, listed an in-memory
`uncle_commitment_set` until 2026-10-12 (`F-373`). The field was **deleted**
(`OBL-C26`, 2026-09-23, in `doc/src/arch/verification-hazop.md`) — nothing read
it, so it was never a cache whose restoration could matter. `chain_state.rs`
records the deletion where the construction and the disconnect-path reversal
used to sit (`src/linear/src/chain_state.rs`).

### MiningState — Block Production

Extracted from the DwowNode god object. Single concern: everything related to
producing blocks via mining.

```
MiningState {
    last_block_time: LastBlockTime,               // rate-limit timestamp
    active_template: Mutex<Option<ActiveTemplate>>, // written only via store_template
    template_generation: AtomicU64,               // publication counter (OBL-C54)
    mining_gate: Arc<Mutex<()>>,                  // sync-check vs mining act (OBL-C56)
    linear_stratum_publisher: Mutex<Option<...>>,
    linear_submit_lock: Mutex<()>,
    linear_genesis_hash: Mutex<Option<HeaderHash>>,
    mm_jobs: Mutex<HashMap<JobId, u64>>,          // JobId -> insertion seq (OBL-C55)
    mm_jobs_submitted: Mutex<HashMap<JobId, u64>>,
    mm_jobs_seq: AtomicU64,
    miner_config: MinerConfig,                    // fee policy, gas limits, tx count
    sync_state: Arc<AtomicU8>,    // 2 = CaughtUp (mine); anything else = Behind (pause)
                                  // legacy 0/1/4 fold into Behind (P2-7)
}
```

### RpcState — Connection Lifecycle

```
RpcState {
    subscribers: HashMap<&str, JsonSubscriber>,
    rpc_connections: Mutex<HashSet<StoppableTaskPtr>>,
    management_rpc_connections: Mutex<HashSet<StoppableTaskPtr>>,
}
```

## Two-Stage PoW Validation

Following Bitcoin Core's pattern exactly:

**Stage 1 (stateless):** `hash_u32 <= block.header.target`
— Hash must meet the block header's own declared target.

**Stage 2 (stateful):** `block.header.target == get_next_work_required(height)`
— The declared target must match what consensus rules require for this height.

```rust
// src/linear/src/consensus.rs
pub fn get_next_work_required(
    &self,
    store: &LinearStore,
    height: BlockHeight,
) -> Result<BlockTarget, LinearError>
```

Genesis returns `BlockTarget::MAX`. For height > 1 there is a fast path —
read the cached `target[H-1]` from the `block_targets` sled tree plus the
last `TIMESTAMP_WINDOW` timestamps and run `compute_adjustment` — and a slow
path that walks the chain from genesis recomputing the target from each
block's timestamp. A gap in local history returns `Err(BlockNotFound)`.

This prevents self-declared-target attacks: a peer cannot mine with
`target = u32::MAX` at height 100 and have it accepted.

Validation failures at each stage SHALL produce phase-typed error barbs
(`type-system.md` §4.1, [consensus.md](consensus.md) 7-phase validation):
`↓bad-proof` (ZK/signature/structural — reject block), `↓bad-nullifier`
(duplicate nullifier — reject block), `↓db-fail` (state corruption — fatal,
restart node).

## Built-in Miner

The node mines internally — no external bash script, no raw TCP connection.
Like Bitcoin Core's `-gen` flag and Geth's `--mine` flag.

```rust
// bin/dwowd/src/lib.rs
async fn miner_task(node: DwowNodePtr) -> Result<()> {
    // 1. Resolve the node's declared mining key (MiningRecipient)
    // 2. Wait for sync_state == CaughtUp
    // 3. Loop:
    //    a. Get latest block, compute next height
    //    b. Get consensus target
    //    c. Build coinbase + mempool transactions
    //    d. Mine nonce (RandomX)
    //    e. Apply block (block_acceptor::accept_block)
    //    f. Broadcast to peers (proto::linear_broadcast::broadcast_block)
    //    g. Rate-limit (min_block_interval)
}
```

## Python Dockernet Model

A 1-to-1 Python model of the full dockernet exists at
`contrib/model/dockernet_model.py`. It models two mining nodes producing
blocks continuously with P2P broadcast and fork resolution. Developers can
run it to understand the block production flow without Docker:

```bash
python3 contrib/model/dockernet_model.py
```

The model mirrors core Rust functions under these model names:
- `PoWConsensus.get_next_work_required()` / `adjust_target()`
- module-level `check_block_header()` — two-stage PoW
- `mine_block()` / `MiningNode.mine_one_block()` — nonce iteration
- `ChainState.connect_block()` — validation + commit
- `MiningNode.start_sync_task()` / `_fetch_and_apply_blocks()` — peer tip query + block fetch

### Merge Mining Model

`contrib/model/merge_mining_model.py` is a standalone executable specification
of Monero merge-mining primitives (`PowSource`, `MoneroPowData`, merge-mining
tag, merkle proof, presence-check DLEq stub, `check_uncle_extension`,
deterministic block hash). It is a 7-check unit model; it does not import or
extend `dockernet_model.py` and models no containers, nodes, p2pool/xmrig
sidecars, ZMQ, or `mm_rpc`.

```bash
python3 contrib/model/merge_mining_model.py
```

For actual testnet topology, the compose/pipeline defines:

- Native: observer + node0 (genesis, then miner) + node1 (miner)
- Merge: observer + node0/node1 (merge-mining) + node2 (native mining) + monerod

## Dockernet Profiles

### Native (`--mode native`)

Default: 3 containers — observer + node0 (genesis, then mines) + node1 (miner).
Mining nodes mine internally via the built-in Rust miner task (no bash loop, no
external xmrig). The built-in miner reads the mining address from the persisted
file and loops indefinitely: mine → apply → broadcast → rate-limit.

### Merge (`--mode merge`)

5 containers: observer + monerod + 3 fullnodes. Two of the fullnodes (node0 and
node1) are merge-mining (dwowd + p2pool sidecar + xmrig sidecar), one (node2) is
native-mining (built-in Rust miner). The monerod mines Monero blocks at fixed
difficulty.

Each merge-mining node is self-contained — p2pool and xmrig run as sidecar
processes inside the node container. No standalone p2pool or xmrig containers.
