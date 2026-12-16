# Local Devnet Setup

> [!NOTE]
> This document includes both permanent reference material and dated operational
> logs from April 2026. For the current testing taxonomy, see:
> - [Level 1: Lightweight Tests](./dev/testing/level-1-lightweight.md)
> - [Level 2: Heavyweight Tests](./dev/testing/level-2-heavyweight.md)
> - [Level 3: Containerized Localnet](./dev/testing/level-3-localnet.md)
> - [Level 4: Containerized Devnet Node](./dev/testing/level-4-devnet.md)

## Overview

A local development network (devnet) for DarkWow testing, funded via block mining rather than a broken faucet. Uses RandomX PoW mining against the local dwowd node's stratum server to generate DRKW tokens for testing.

## Quick Start

```bash
# Terminal 1: Start a single genesis-mining node. `darkwow node` execs dwowd with
# MINING_ENABLED=true and CREATE_GENESIS=true for the genesis role. `keys.toml`
# must declare a `[node0]` section with `wallet_secret`; `--keys` is required.
./target/release/darkwow node --role genesis --identity node0 --keys keys.toml

# Terminal 2: Check balance (the node's built-in miner mines; there is no wallet
# `mine` command). Wallet commands need WALLET_NAME and --keys/KEYS_FILE; configure
# a devnet full-node peer under [network_config."darkwow-devnet".net] for sync.
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet wallet balance
```

The shipped configs do not wire devnet P2P: `bin/dwowd/dwowd_config.toml` has no inbound listener
for `darkwow-devnet`, and `bin/dww/dww_config.toml` ships `peers = []`. The wallet's sync task
therefore skips and scans no blocks until both sides are configured. Add the devnet P2P settings:

```toml
# bin/dwowd/dwowd_config.toml
[network_config."darkwow-devnet".net]
active_profiles = ["tcp+tls"]

[network_config."darkwow-devnet".net.profiles."tcp+tls"]
inbound = ["tcp+tls://127.0.0.1:31342"]

# bin/dww/dww_config.toml — update the existing section
[network_config."darkwow-devnet".net]
peers = [{ url = "tcp+tls://127.0.0.1:31342" }]
magic_bytes = [241, 227, 197, 179]
localnet = true
```

## How It Works

1. **dwowd** runs the chain and, with `MINING_ENABLED=true` (the `genesis`/`miner` roles),
   its built-in `miner_task` mines once sync reaches `CaughtUp`.
2. Each mined block pays the node's declared key: PoW rewards (~13.8 DRKW at height 1,
   decaying — see the emission curve's `expected_reward`).
3. With those P2P settings, the wallet scans blocks from the node and discovers the commitments.
   External xmrig miners can instead submit through the stratum server (port 28347 when enabled)
   if configured; that is an alternative submission path, not a wallet command.

## Key Components

### dwowd (daemon)
- Stratum server: `127.0.0.1:28347` when enabled (`[network_config."darkwow-devnet".stratum_rpc]`
  is commented out in the shipped config)
- RPC endpoint: `127.0.0.1:28345`
- Management RPC: `127.0.0.1:28346`
- Config: `bin/dwowd/dwowd_config.toml`
- Fast local mining: set `mining_easy = true` under `[network_config."darkwow-devnet".net]`
  or configure PoW under `[network_config."darkwow-devnet".net.pow]`. There is no
  `pow_fixed_difficulty` field; unknown config keys are silently ignored.

### dwow_wallet (CLI wallet)

**Global flags:**
```
-c, --config <config>      Configuration file to use
-n, --network <network>    Blockchain network to use [default: darkwow-devnet]
--keys <path>              Path to keys.toml (required identity; or KEYS_FILE)
--production               Enable production security checks
-l, --log <path>           Log file path
-v, -vv, -vvv              Increase verbosity (occurrences)
-h, --help                 Print help
-V, --version              Print version
```

**Top-level commands** (`bin/dww/src/args.rs`, the `WalletCommand` enum):

```
dwow_wallet transfer <amount> <asset-id> <recipient>   Send a note
dwow_wallet redeem <cap-id>                            Redeem a capability
dwow_wallet burn <cap-id>...                           Burn capabilities
dwow_wallet broadcast                                  Broadcast a raw transaction
dwow_wallet scan [--reset <height>]                    Rescan the chain
dwow_wallet sync <init|status>                         Sync bookkeeping
dwow_wallet daemon                                     Run the wallet daemon
dwow_wallet position                                   List positions from the capability catalogues
dwow_wallet diagnostic                                 Print diagnostic information
dwow_wallet wallet <subcommand>                        Wallet database operations (below)
dwow_wallet contract <subcommand>                      Contract operations (below)
```

**Wallet subcommands** (`WalletSubcmd`) — the enum has exactly these eight:

```
dwow_wallet wallet initialize               Initialize the wallet database
dwow_wallet wallet address                  Get the default address
dwow_wallet wallet addresses                Print all addresses
dwow_wallet wallet default-address <index>  Set the default address
dwow_wallet wallet balance [--porcelain]    Query known balances
dwow_wallet wallet secrets                  Print all secret keys
dwow_wallet wallet tree                     Print the Merkle tree
dwow_wallet wallet capabilities             List the wallet's capabilities
```

**Contract subcommands** (`ContractSubcmd`):

```
dwow_wallet contract deploy <deploy-auth> <wasm-path> [deploy-ix]             Deploy a contract
dwow_wallet contract show <contract-id>                                       Print a contract
dwow_wallet contract lock <deploy-auth>                                       Lock a contract
dwow_wallet contract invoke <contract-id> <function> [--params json] [--recipient address]  Call a function
```

**This reference listed subcommands the parser rejects** (`F-601`/`F-602`). The wallet block named
four that are not variants of `WalletSubcmd` — `commitments`, `import-secrets`, `keygen` and
`mining-config` — and the contract block named six more that are not variants of `ContractSubcmd`
(`dao-escrow-init`, `drain-protection-init`, `enable-drain-protection`, `export-data`,
`generate-deploy`, `list`). Ten rows, none of which resolves. The lists above are the enums' own
variants; run `dwow_wallet wallet --help` rather than trusting a copied list.

**Universal Contract Invocation:**
```
dwow_wallet contract invoke <contract-name-or-id> <function> --params '{...}' [--recipient <address>]

# Example: pay a DAO-Escrow premium
dwow_wallet contract invoke dao_escrow pay_premium --params '{"...": "..."}'

# --params takes an inline JSON string, not a filename; it must match the
# manifest's schema for the selected function.
# `enable_drain_protection` (0x06) was retired and is not a valid selector.
```

## Mining Details

- **Algorithm:** RandomX (rx/0)
- **Difficulty:** from `[network_config."darkwow-devnet".net.pow]`/defaults, or `mining_easy = true`;
  there is no `pow_fixed_difficulty` key (it is not a field of the config schema and is ignored)
- **Block reward:** ~**13.8 DRKW** per mined block at height 1 — `INITIAL_REWARD` is
  `1_383_764_049` base units and a DRKW is `10^8`, so the emission curve's first block is 13.83764049
  DRKW, and it decays from there. This line said "20 DRKW" until 2026-10-12 (`F-601`); the figure for
  any given height is `expected_reward(h)` in `src/sdk/src/blockchain.rs`.
- **Blob structure:** 292 bytes (`BlockHeader::MINING_BLOB_LEN`) — see
  [stratum.md §292-Byte Mining Blob Layout](arch/consensus/stratum.md#292-byte-mining-blob-layout)
- **Target:** 8 bytes MSB of 32-byte target, padded with zeros to 32 bytes for comparison
- **Nonce:** 4 bytes at blob byte offset 39 (little-endian u32)

## Full Workflow

### 1. Initialize wallet (first time only)

See [Wallet Architecture](arch/wallet.md) for wallet initialization. The wallet
derives its identity from `keys.toml`; set `WALLET_NAME` and pass `--keys` or
`KEYS_FILE`. Use `-c bin/dww/dww_config.toml -n darkwow-devnet` for localnet dev.

### 2. Start localnet
`contrib/localnet/` does not exist. Start a single genesis-mining node through the
top-level CLI (it execs `dwowd` with `MINING_ENABLED=true` and `CREATE_GENESIS=true`):

```bash
./target/release/darkwow node --role genesis --identity node0 --keys keys.toml
```

### 3. Mine blocks
There is no wallet `mine` command. The node's built-in `miner_task` mines once sync
reaches `CaughtUp`; for a one-off block, call the node's `miner.mine_linear` RPC. The
wallet must use the **same** network as the daemon (`-n darkwow-devnet`, not `localnet`).

### 4. Check balance
```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet wallet balance
```

### 5. Scan blockchain
```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet scan
# Or reset and rescan from block 0:
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet scan --reset 0
```

### 6. List known capabilities
```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet wallet capabilities
```

### 7. Deploy a contract
```bash
# Generate a deploy authority secret (prints hex to stdout), or use a declared hex key
DEPLOY_AUTH=$(darkwow account generate)

# Deploy contract (positional <secret_hex> <wasm_path>; asks for confirmation and
# broadcasts automatically — no pipe to broadcast)
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet contract deploy "$DEPLOY_AUTH" <wasm-path>
```

### 8. Verify deployment
```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet contract show <contract-id>
```

## Network Ports

| Service | Port | Purpose |
|---------|------|---------|
| dwowd RPC | 28345 | JSON-RPC for wallet commands |
| dwowd management | 28346 | Management JSON-RPC (`p2p.get_info`, etc.) |
| dwowd stratum | 28347 | Stratum server for block mining (enable `[network_config."darkwow-devnet".stratum_rpc]`) |

## Troubleshooting

```bash
# If "Resource temporarily unavailable" error on wallet db:
# Kill any running dwow_wallet processes
pkill -f "dwow_wallet.*mine"

# Then retry wallet commands
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet wallet balance
```

## CLI Quirks

### scan is a top-level subcommand, not wallet scan

The `scan` command is not under `wallet` - it's a top-level subcommand:
```bash
dwow_wallet scan                    # Correct - scan blockchain
dwow_wallet wallet scan             # Wrong - this doesn't exist
```

This differs from other wallet operations which are under `dwow_wallet wallet <subcommand>`.

### Config file location

The config defaults to `~/.config/dwow/dww_config.toml`; `-c` selects a custom
path. On first run, if the file is missing, the loader writes the embedded default
template there and exits asking you to review it; after that `-c` is optional:
```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet -c bin/dww/dww_config.toml -n darkwow-devnet wallet balance
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet -n darkwow-devnet wallet balance      # uses ~/.config/dwow/dww_config.toml
```

### --reset uses space, not equals

The `--reset` flag for scan uses space-separated syntax:
```bash
dwow_wallet scan --reset 0     # Correct - space
dwow_wallet scan --reset=0    # Wrong - equals sign doesn't work
```

### broadcast reads raw transaction bytes from stdin

The `broadcast` command reads raw binary `dwow_serial`-encoded transaction bytes
from stdin (it calls `deserialize_async`), not base64 text. Commands such as
`contract deploy`, `contract invoke`, `contract lock` and `transfer` print
base64 text and already broadcast themselves after confirmation, so piping them
to `broadcast` does not work:
```bash
dwow_wallet broadcast < tx.bin     # tx.bin is raw serialized transaction bytes
```

### balance shows unspent only

`dwow_wallet wallet balance` shows only unspent balances. Spent commitments are not included in the balance calculation.

### capability values are in raw units

There is no `wallet commitments` subcommand. `dwow_wallet wallet capabilities`
(alias `coins`) prints one compact line per held capability:
`<cap_id> value=<raw u64> token=<asset_id bs58>` — no pretty table and no
decimal-formatted value. The DRKW token has 8 decimal places, so divide raw
values by `10^8` for display.

### contract listing

There is no `contract list` subcommand. `dwow_wallet contract show <contract-id>`
prints a deployed contract's metadata. The wallet also has no interactive shell.
