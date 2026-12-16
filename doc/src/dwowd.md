# DarkWow Daemon (dwowd)

`dwowd` is the universal full-node daemon. It provides the canonical chain state
initialization (`Dwowd::init_linear()`), block validation, WASM execution, P2P
serving, and mining infrastructure. See [Wallet vs Daemon Architecture](arch/wallet-vs-daemon.md)
for how the wallet differs — the wallet is a separate full node process with its own
SQLite `wallet.db` (`chain_blocks`) and P2P sync. `dwow_wallet` is a one-shot CLI plus
an optional daemon mode (persistent P2P sync, auto-scan, and a unix-socket JSON-RPC
server); CLI commands route sled-backed work through that daemon when its socket exists.
The daemon binds `/tmp/dww-darkwow-testnet.sock` for `Network::Testnet` (both devnet and
testnet configurations), while `WalletRpcClient` looks for
`/tmp/dww-{configured-network}.sock`.

The daemon validates the blockchain, processes transactions, and provides
JSON-RPC and stratum interfaces. Mining nodes add PoW block production and
stratum serving on top of the daemon; wallet nodes are a separate full-node
wallet process that adds key management, block scanning, and transaction
building.

**Design rule**: Never duplicate `Dwowd::init_linear()`. CChainState and its sled
store belong to the daemon; the wallet is a separate full node with its own SQLite
`wallet.db` (`chain_blocks`) that syncs over P2P independently. It neither opens
`dwowd`'s sled database nor requires a running daemon.

## Architecture

### Component Map

```
DwowNode (top-level node state)
├── CChainState (sled-backed, height-indexed, pure coordinator)
│   ├── store: Arc<LinearStore> (sled trees: blocks, transactions, contracts, uncles, consensus, commitment_set, nullifiers, supply_chain, block_targets, contract_risk, contracts_undo, uncles_by_height)
│   ├── consensus: Mutex<PoWConsensus> (target adjustment, proof verification)
│   ├── FinalityConfig (anchoring mode + Caribina)
│   ├── commitment_set / nullifier_set / spent_nullifiers (double-mint / double-spend protection)
│   └── RandomX VM cache (keyed per-block)
├── TxBackend (per-transaction state access — overlay + store, never CChainState)
├── Mempool (fee-ordered multi-queue, crates/dwow-mempool)
├── DwowMinersRegistry (stratum server + mm_rpc server)
├── P2P handler (linear_sync + linear_broadcast)
├── RPC connection trackers (main + management)
├── JSON-RPC subscribers (blocks, dnet)
├── Built-in mining task + mempool maintenance task
├── Block template cache (current mining round)
└── Stratum publisher (push job notifications)
```

`Dwowd` wraps `DwowNode` with six `StoppableTask` handles: `dnet_task`,
`rpc_task`, `management_rpc_task`, `consensus_task`, `miner_task` and
`mempool_task`. There is no ZK materials cache — since b6bf44f79 the coinbase
carries no proof, so there is no proving key to hold.

### CChainState — Single Authoritative State

The daemon uses a **single** CChainState instance, replacing the previous
dual-LinearBlockchain pattern (removed in commit `597691582`). This follows
Bitcoin Core's CChainState pattern and gETH's single-state design.

| Property | Previous (deleted) | Current |
|----------|-------------------|---------|
| Architecture | Two `LinearBlockchain` instances (P2P layer + daemon wrapper), shared sled store | Single `CChainState` (strongly-typed, all state self-contained) |
| Height tracking | Independent (diverged caches) | Single `AtomicU64` — always consistent |
| WASM execution | `blockchain.rs` wrapper (766 lines) | `execution::execute_block()` (its `TxBackend` overlay), driven by `CChainState::connect_block()` |
| Block insertion | `apply_block()` (dead code) | `connect_block()` — single insertion path |

The CChainState owns all chain data: sled trees, PoW consensus, VM caches,
and commitment/nullifier sets; peer/host state lives in the P2P `Hosts`.
There are no wrappers, no duplicated caches, and no independent height counters.

### State Atomicity

Block execution in `execute_block()` is **atomic**: all contract
state changes within a block either commit together or not at all. This is
achieved via the [`sled-overlay`](https://docs.rs/sled-overlay/latest/sled_overlay/)
crate — the same atomicity mechanism used in the upstream project's fork-aware
consensus.

**How it works:**

1. **`SledTreeOverlay`** wraps the contracts sled tree. All `db_insert`,
   `db_get`, `db_remove`, `db_contains_key`, `contract_lookup`, `contract_init`,
   `contract_insert_bincode`, and `contract_get_bincode` calls go through an
   in-memory BTreeMap — nothing touches sled during execution.

2. **`TxBackend`** implements `RuntimeBackend` and routes state operations
   through the overlay. It holds only `Arc<LinearStore>` (for read-only
   contract data lookups) — the `CChainState` coordinator is never in
   the execution path. Chain queries (`last_block_height`, `get_tx`, etc.)
   go through the store.

3. **Per-call checkpoint/rollback**: Before each contract call,
   `overlay.checkpoint()` snapshots the current state. If `metadata()`,
   `exec()`, or `apply()` fails, `revert_to_checkpoint()` rolls back only that
   call's writes — prior successful calls in the same block are preserved.

4. **Atomic commit**: When all calls succeed, `overlay.aggregate()` produces a
   `sled::Batch` and `apply_batch()` writes it to the contracts tree as a
   single atomic operation. If the process crashes mid-block, nothing has
   been written to sled.

```
execute_block()          # `CChainState::connect_block` drives it; there is no `apply_block_with_uncles` (`F-618`)
 ├── Create base SledTreeOverlay on contracts tree
 ├── For each call (block + uncles, executed sequentially):
 │    ├── Clone overlay from base → TxBackend { overlay, store }
 │    ├── overlay.checkpoint()
 │    ├── Runtime::new(wasm, backend, ...)
 │    ├── runtime.metadata(&call_data)   ← reads/writes go to overlay
 │    ├── runtime.exec(&call_data)       ← ZK verification, circuit logic
 │    ├── runtime.apply(&[])             ← state changes staged in overlay
 │    ├── On failure: revert_to_checkpoint() — only this call undone
 │    └── On success: compute diff, keep state in overlay
 ├── Merge diffs deterministically (sort by tx hash, canonical-first)
 ├── Canonical diffs applied, then uncle diffs (subtract canonical total)
 ├── overlay.aggregate() → sled::Batch
 ├── contracts_tree.apply_batch(batch)  ← single atomic sled write
 ├── insert_validated_block(block)
 └── store uncles
```

### WASM Runtime

Contract execution uses the [`wasmer`](https://wasmer.io/) WebAssembly runtime
with the **Singlepass** compiler backend by default. Singlepass provides fast
compilation and predictable stack usage, matching the upstream project's proven
configuration.

**Singlepass is the only backend.** Cranelift was reachable through a
`cranelift-compiler` Cargo feature, offering 3-10× faster WASM execution at the cost
of deeper native stack frames. It was never the default, for the reason this section
already gave — stability and determinism take precedence over raw execution speed —
but the option existing as a Cargo feature **defeated that intent**: `--all-features`
silently selected it, and that is the flag `make test` and seven other Makefile
targets use, so the test suite verified a different WASM backend from the one the
node ships (`contrib/docker/testnet-node/Dockerfile` builds `cargo build -p dwowd
--release`, without the flag). The two backends are not guaranteed to agree, and this
repository relies on them agreeing: `src/runtime/vm_runtime.rs` allows scalar floats
precisely because they are deterministic *within a single backend*. The feature, its
optional dependency and the `cfg` that selected the backend were removed on
2026-09-25, so no flag can select one. When wasmer's concurrency model matures,
alternative approaches can be re-evaluated:

- **Batch compilation**: Dedicated compilation threads with compiled artifact
  caching (requires wasmer Engine-per-thread safety)
- **Thread pools**: WASM instances in thread pools with Engine-per-thread
  isolation
- **Alternative runtimes**: wasmtime or other WASM runtimes with better
  concurrency support

| Aspect | Detail |
|--------|--------|
| Compiler | Singlepass, unconditionally — `wasmer_compiler_singlepass::Singlepass as Compiler` in `src/runtime/vm_runtime.rs`. A `cranelift-compiler` feature used to make this selectable and was removed 2026-09-25 |
| Module cache | None — always recompile (avoids cross-Engine corruption) |
| Stack requirement | Default OS stack (8 MB) — no special configuration needed |
| Block gas limit | `BLOCK_GAS_LIMIT = 100_000_000_000` (250× per-call `GAS_LIMIT` of 400M) |
| Max calls per block | Bounded by gas, not by a count: `BLOCK_GAS_LIMIT / GAS_LIMIT = 250` calls, since template assembly charges each call `GAS_LIMIT` against the block budget (`bin/dwowd/src/registry/model.rs`). **There is no `MAX_CALLS_PER_BLOCK` constant** — this cell claimed one existed and was "enforced at template generation"; nothing in the tree enforced it, and no such symbol exists (measured 2026-09-25). `MinerConfig.max_txs = 250` states the same figure independently |

The dependency set is Singlepass only:
```toml
wasmer = { version = "6.1.0", features = ["singlepass"] }
wasmer-compiler-singlepass = { version = "6.1.0", optional = true }
```

Note that `wasmer` still links `wasmer-compiler-cranelift` through its own default
features, so the crate appears in `cargo tree`. That is not a backend choice: nothing
instantiates Cranelift, and the linker drops it — a `-p dwowd` build measures 0
cranelift symbols against 994 singlepass ones.

## Startup Sequence

```
main()
 ├── Parse CLI args + TOML config (network, finality mode, RPC settings)
 ├── Open/create sled database
 ├── Build P2P settings from config
 └── Dwowd::init_linear(network, sled_db, db_path, net_settings, ex, finality_config)
      ├── Create CChainState with sled DB, PoWConfig, and FinalityConfig
      ├── Create genesis block carrying 9 embedded deployment txs (only when create_genesis=true; see Genesis Contracts)
      ├── Mine genesis block at height 1 (target=u32::MAX, instant pass)
      ├── Resolve NODE_NAME section from --keys keys.toml via AccountManager::open; hard error if missing; never generate/cache
      ├── Initialize P2P handler (linear_sync + linear_broadcast protocols)
      ├── Initialize miners registry (stratum + mm_rpc listeners)
      ├── Initialize JSON-RPC subscribers (blocks, dnet)
      └── Return Dwowd with node + 6 StoppableTask handles

main() continues:
 └── Dwowd::start(ex, rpc_settings, management_rpc, stratum_rpc, mm_rpc, config)
      ├── Spawn dnet subscriber task (forwards P2P events to JSON-RPC subscribers)
      ├── Spawn main JSON-RPC server (DefaultRpcHandler)
      ├── Spawn management JSON-RPC server (ManagementRpcHandler)
      ├── Start miners registry (stratum + mm_rpc listeners)
      ├── Start P2P network (listener + dialer + sync + broadcast handlers)
      ├── Spawn consensus task (P2P block sync: GetTip/GetBlocks, full validation, reorg)
      ├── Spawn built-in miner task when MINING_ENABLED=true (waits for CaughtUp)
      └── Return Ok(())

main() blocks on signal handler (SIGINT/SIGTERM), then calls Dwowd::stop()
```

### ZK Material Initialization

The coinbase is plaintext (b6bf44f79) — no ZK proving keys are loaded for it.
The `LinearPowRewardZk` struct (Mint_V1 circuit + proving key) was deleted; there
is no lazy ZK initialization on the mining path.

### Mining Keypair

Key resolution goes through `AccountManager::open(keys_toml, network, section)`; `dwowd`
resolves the section from `NODE_NAME`. There is **one** path: the node reads exactly one
declared `wallet_secret` from `keys.toml` section `[<section>]`, derives the keypair, and
uses it. A missing file or section is a **hard error** — a key is never generated, cached,
or read from an env fallback (`crates/dwow-accounts/src/lib.rs:184-232`).

This is why the Docker entrypoint starts the node with `--keys /run/config/keys.toml`, and
why there is no `LOCALNET` auto-generation gate: a non-deterministic or non-owner-declared
identity is a catastrophic failure (broken consensus and unspendable rewards for a miner,
loss of funds for a wallet). To share a key between a mining node and a wallet, declare the
same `wallet_secret` in both `keys.toml` files. Only wallet forwarding keys may be copied;
mining keys stay on the mining node.

## Task Graph

All concurrent tasks spawned by `Dwowd::start()`:

| Task | Purpose | Runtime |
|------|---------|---------|
| **dnet subscriber** | Forwards P2P events to `dnet.subscribe_events` JSON-RPC subscriber | Loop forever |
| **main JSON-RPC** | Serves `DefaultRpcHandler` — blockchain, contract, tx, stratum methods | `listen_and_serve` |
| **management JSON-RPC** | Serves `ManagementRpcHandler` — shutdown, status | `listen_and_serve` |
| **stratum listener** | TCP server for xmrig-compatible stratum protocol | Accept loop |
| **mm_rpc listener** | TCP server for merge mining (Caribina/p2pool bridge) | Accept loop |
| **P2P listener** | Transport listener (inbound connections via TCP, TLS, Tor, Nym, QUIC, Unix) | Accept loop |
| **P2P dialer** | Outbound connections to seed nodes | Dial loop |
| **linear sync** | Block download from peers (GetBlocks/Blocks) | Periodic + on-connect |
| **linear broadcast** | BlockBroadcast relayed by every node accepting a canonical block via fan-out (k = max(2, ceil(log2 N)); flood only for ≤ 2 peers) | On-block-insert |
| **consensus** | P2P block sync: queries peer tips, pulls blocks via GetBlocks, validates and applies them, reorgs to the heavier chain | 30 s periodic loop + on-connect |
| **miner** | Built-in mining loop; starts only when `MINING_ENABLED=true`, waits for `SyncState::CaughtUp`, pauses when Behind, holds `mining_gate` from the CaughtUp re-check through block acceptance | Continuous loop |
| **mempool maintenance** | Evicts stale transactions (`evict_stale`) every 300 s; spawned by `Dwowd::start()` | 300 s loop |

### Key Architectural Point

Mining is a **built-in background loop**, and it is opt-in. `MINING_ENABLED`
defaults to `false` (join-first: the node is an observer that syncs); when it is
true, `Dwowd::start()` spawns `miner_task`, which waits for `SyncState::CaughtUp`,
then mines continuously on the local RandomX VM, re-checking sync state each
iteration and pausing while Behind (`bin/dwowd/src/lib.rs:1156,1464`). The
consensus task is not a placeholder: it is the P2P sync loop that pulls and
fully validates blocks (`bin/dwowd/src/task/consensus_linear.rs`).

Two other paths can still produce a block or a submission:

- **`miner.mine_linear`** — Dev RPC: mines one block on demand
- **Stratum `submit`** — external xmrig submits a solved nonce over TCP

The built-in miner replaced the old bash `/dev/tcp` loop; it is the production
path (`bin/dwowd/src/lib.rs:1156`).

## RPC Layer

### Main JSON-RPC Server

Default port: `tcp://127.0.0.1:31345`. Methods:

| Namespace | Methods | Purpose |
|-----------|---------|---------|
| `ping` | | Health check, returns `"pong"` |
| `clock` | | Node wall clock time |
| `blockchain` | `get_target`, `get_height`, `get_sync_state`, `last_confirmed_block`, `get_block_linear`, `get_contract_state_linear`, `get_cumulative_supply`, `subscribe_blocks`, `lookup_zkas`, `get_tx` | Chain state, ZK lookup, pub-sub |
| `tx` | `submit_linear`, `simulate`, `calculate_fee` | Transaction submission and fee estimation |
| `contract` | `invoke`, `deploy` | WASM contract interaction |
| `miner` | `mine_linear` | Dev mining (local RandomX) |

### Stratum Server

Default port: `tcp://127.0.0.1:31347`. xmrig-compatible TCP protocol.

Methods: `login` (subscribe + get job), `submit` (submit solved nonce).

Full specification at [Stratum Protocol](arch/consensus/stratum.md).

### Management JSON-RPC Server

Internal management interface. Methods: `ping`, `dnet.switch`, `dnet.subscribe_events`, `p2p.get_info`, `accounts.show`.

### Merge Mining RPC (mm_rpc)

Disabled by default (its shipped config section is commented out). When enabled it uses
`http+tcp://127.0.0.1:31348` for p2pool's HTTP JSON-RPC and requires `monerod_url` /
`--monerod-rpc-url`.

Methods: `merge_mining_get_chain_id`, `merge_mining_get_aux_block`,
`merge_mining_submit_solution`.

## P2P Layer

Custom P2P stack (`net`/`transport` crates) with two application-level protocols:

### Linear Sync Protocol

Request/response protocol for block download. Messages:
- `GetBlocks` (start_height, count) → `Blocks` (up to 20 blocks)
- `GetTip` → `Tip` (current height + hash)

Sync is triggered on peer connect and periodically. Max 20 blocks per response
(`LINEAR_SYNC_BATCH`).

### Linear Broadcast Protocol

One-way block propagation. `BlockBroadcast` messages are forwarded by every node
accepting a canonical block using structured fan-out (`k = max(2, ⌈log₂ N⌉)`),
falling back to flood broadcast only when the node has ≤ 2 peers. Propagation is
therefore multi-hop.

## Native Contracts

`dwowd` ships with nine genesis contracts deployed at block 1 — two
consensus-critical (Deployooor, NativeToken) and seven ecosystem infrastructure
(PromissoryNote, Identity, Oracle, Attestation, Purse, Box, MultiSig). See
[Genesis Contracts](arch/genesis.md) for the full list and ContractId derivation.

All are embedded in the binary via `include_bytes!` and carried as deployment
transactions in the genesis block; the genesis-deployment consensus rule
materializes them when that block executes — on the authority that creates it
(`create_genesis=true`) and on every node that syncs genesis. No contract
deployment happens at startup.

## Configuration

Config lives at `~/.config/dwow/dwowd_config.toml`. Example for darkwow-testnet:

```toml
network = "darkwow-testnet"

[network_config."darkwow-testnet"]
database = "~/.local/share/dwow/dwowd/darkwow-testnet"
skip_sync = false
create_genesis = false

[network_config."darkwow-testnet".rpc]
rpc_listen = "tcp://127.0.0.1:31345"

[network_config."darkwow-testnet".stratum_rpc]
rpc_listen = "tcp://127.0.0.1:31347"

[network_config."darkwow-testnet".finality]
mode = "always"               # "always" | "native" | "signaled"
caribina_enabled = true

[network_config."darkwow-testnet".net]
localnet = false
inbound = ["tcp+tls://0.0.0.0:31342"]
seeds = ["tcp+tls://seed.darkwow.org:31340"]
active_profiles = ["tcp+tls"]
outbound_connections = 8

[network_config."darkwow-testnet".net.pow]
target_block_time = 120       # seconds between blocks
initial_target = 268435455    # 0x0FFFFFFF (~16 hashes expected per block)
min_target = 1                # hardest possible
max_target = 4294967295       # u32::MAX, easiest possible
min_block_interval = 10       # minimum seconds between blocks
```

### CLI Flags

| Flag | Description |
|------|-------------|
| `-c` / `--config` | Configuration file path |
| `-n` / `--network` | Network name (`darkwow-testnet`, `darkwow-devnet`) |
| `-l` / `--log` | Log file path |
| `-v` / `--verbose` | Increase verbosity (`-vvv` supported) |
| `--finality-mode` | Override finality mode: `native`, `always`, `signaled` |
| `--finality-disable-caribina` | Disable Caribina Arweave anchoring |
| `--finality-enable-monero` | Enable Monero p2pool anchoring (default: false) |
| `--monero-min-confirmations` | Monero confirmations before finality (default: 3) |
| `--monerod-rpc-url` | monerod JSON-RPC URL for anchor verification |

## Shutdown Sequence

```
Dwowd::stop()
 ├── Stop dnet subscriber task
 ├── Stop main JSON-RPC server
 ├── Stop management JSON-RPC server
 ├── Stop miners registry (stratum + mm_rpc)
 ├── Stop P2P handler
 ├── Stop miner task
 ├── Stop mempool task
 ├── Stop consensus task
 └── Flush sled database
```

## Key Declaration

Every node and wallet reads its key from a declared `keys.toml` section; there is no
`WALLET_SECRET` env var and no `mining_secret` file. The Docker entrypoint mounts
`--keys /run/config/keys.toml`. `AccountManager::open()` hard-errors when the file or the
section is missing — a key is never generated. Do not copy a mining key to a wallet; only
wallet forwarding keys may be shared.

## Coinbase Forwarding (Removed)

The `FORWARD_DESTINATION` override has been removed. The coinbase always goes to the
miner's own declared key — `build_linear_coinbase` derives the recipient from the node's
declared identity, with no forwarding recipient field.

To distribute rewards to another address, a wallet holding the mining secret creates a
standard `NativeToken::TransferV1` after `COINBASE_MATURITY` blocks — the same pattern as
Bitcoin pool operators distributing rewards. In local testing, a wallet decrypts coinbase
rewards by declaring the same secret as the mining node in the shared `keys.toml`.

## Source Layout

| Path | Purpose |
|------|---------|
| `bin/dwowd/src/main.rs` | CLI parsing, config, entrypoint |
| `bin/dwowd/src/lib.rs` | DwowNode, Dwowd, init_linear, start, stop |
| `bin/dwowd/src/block_acceptor.rs` | block_acceptor — accept_block(), single block acceptance path |
| `src/linear/src/execution.rs` | TxBackend, BLOCK_GAS_LIMIT, execute_block() WASM execution |
| `crates/dwow-mempool/src/lib.rs` | Mempool (three-tier high/medium/low FIFO queues; created in-memory by dwowd; persistent constructor exists but is unwired) |
| `bin/dwowd/src/rpc/stratum.rs` | Stratum protocol (login, submit) |
| `bin/dwowd/src/rpc/miner.rs` | Dev mining RPC (mine_linear) |
| `bin/dwowd/src/registry/model.rs` | Block template generation, plaintext coinbase |
| `bin/dwowd/src/proto/linear_sync_client.rs` | P2P sync protocol |
| `bin/dwowd/src/proto/linear_broadcast.rs` | P2P block broadcast |
| `bin/dwowd/src/task/consensus_linear.rs` | Consensus task: P2P block sync, full validation, reorg |
| `src/runtime/vm_runtime.rs` | WASM VM runtime (Singlepass compiler, no module cache) |
| `src/runtime/import/db.rs` | WASM host functions: db_set, db_get, db_remove, db_contains_key |
| `src/linear/src/block.rs` | BlockHeader, Block, UncleBlock, mining blob |
| `src/linear/src/consensus.rs` | PoWConsensus (target adjustment, proof check) |
| `src/linear/src/finality.rs` | FinalityConfig, three modes |
| `src/linear/src/chain_state.rs` | CChainState — single authoritative chain state |
| `src/linear/src/store.rs` | LinearStore (sled trees: blocks, transactions, contracts, uncles, consensus, commitment_set, nullifiers, supply_chain, block_targets, contract_risk, contracts_undo, uncles_by_height) — shared by CChainState |
| `src/sdk/src/blockchain.rs` | Emission schedule, expected_reward() |

## Related Documentation

- [Consensus](arch/consensus/consensus.md) — PoW consensus and block production
- [Stratum Protocol](arch/consensus/stratum.md) — xmrig-compatible mining protocol
- [Linear Blockchain](arch/consensus/linear_blockchain.md) — Uncle Merkle, PoW, WASM
- [Consensus & Coinbase](arch/consensus-coinbase.md) — Emission schedule, rewards, merge mining
- [Contract Deployment Pipeline](arch/dwowd_contract_pipeline.md) — WASM deployment flow
- [Testing Overview](dev/testing/overview.md) — Four-level testing taxonomy
