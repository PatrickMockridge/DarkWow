# Mining and Transacting on DarkWow Testnet

> **See also:** [Level 3: Containerized Localnet](../dev/testing/level-3-localnet.md)
> for Docker-based multi-node testnet mining, and the
> [darkwow-testnet README](https://github.com/PatrickMockridge/DarkWow/blob/linear-master/contrib/docker/darkwow-testnet/README.md)
> for the containerized devnet with pre-configured wallet and xmrig mining.

This guide covers joining the DarkWow testnet (`darkwow-testnet`) as a mining
node and using the wallet to transact. Mining uses **xmrig** connecting to
dwowd's built-in stratum server (RandomX `rx/0`).

For **merge mining** with Monero+p2pool, see [merge-mining.md](merge-mining.md).

**Scope boundary:** DarkWow-native mining pools (DRKW reward distribution
without Monero merge mining) are an ecosystem concern — this repo provides
the node software; pool protocols and reward distribution schemes use the
same stratum interface but are not bundled here.

## Prerequisites

- Built binaries: `dwowd`, `dwow_wallet` (`cargo build -p dwowd -p dwow_wallet --release`)
- xmrig installed (`xmrig` in PATH)

## Step 1: Declare a Mining Key

Every node mines to a key declared in a `keys.toml` file, selected at boot by
the `NODE_NAME` environment variable — the coinbase reward is bound to this
key, and no wallet address is configured on the node. Generate the secret
with the key-lifecycle service and write a section for your node:

```bash
darkwow account generate    # prints a fresh secret as hex
```

```toml
# keys.toml
[node0]
wallet_secret = "<64-char hex secret>"
```

The wallet that imports the same secret (its own `--keys keys.toml` section)
discovers your mining rewards during scan.

## Step 2: Create dwowd Config

Create `dwowd_config.toml`:

```toml
# DarkWow testnet configuration for mining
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
# Finality mode: "always" (default) | "native" | "signaled"
# mode = "always"
# Enable Caribina Arweave anchoring (default: true)
# caribina_enabled = true
# Enable Monero p2pool anchoring (default: false, requires p2pool)
# monero_enabled = false
# Monero confirmations required before finality (default: 3)
# monero_min_confirmations = 3
# monerod JSON-RPC URL for full anchor verification (optional)
# monerod_url = "http://127.0.0.1:18081/json_rpc"

[network_config."darkwow-testnet".net]
localnet = false
active_profiles = ["tcp+tls"]
inbound = ["tcp+tls://0.0.0.0:31342"]
hostlist = "~/.local/share/dwow/dwowd/darkwow-testnet/hostlist.tsv"
seeds = ["tcp+tls://lilith0.dark.fi:31340", "tcp+tls://lilith1.dark.fi:31340"]
outbound_connections = 8

[network_config."darkwow-testnet".net.pow]
# Block target time in seconds (parsed as net_settings.pow.target_block_time)
target_block_time = 120
```

`create_genesis` is a required field with no serde default; set it `true` only
on the genesis authority. PoW settings live under `.net.pow`, not a top-level
`.pow` section (a top-level `.pow` is silently ignored).

No wallet address goes in the config — mining rewards bind to the node's
declared key (Step 1), selected at boot by `NODE_NAME` and `--keys keys.toml`.

The `[finality]` section enables Caribina Arweave anchoring by default —
every mined block is timestamped on Arweave and cannot be reorganized.
Set `mode = "native"` or pass `--finality-mode native` to disable all
finality (useful for local testing where Arweave HTTP calls add latency).
Monero p2pool anchoring can be enabled with `monero_enabled = true` or
`--finality-enable-monero` for merge mining setups.

## Step 3: Create dwow_wallet Wallet Config

Create `dww_config.toml`:

```toml
# DarkWow CLI wallet configuration
network = "darkwow-testnet"

[network_config."darkwow-testnet"]
wallet_path = "~/.local/share/dwow/dww/darkwow-testnet/wallet.db"
wallet_pass = "test123"

[network_config."darkwow-testnet".net]
peers = [{ url = "tcp+tls://<full-node-host>:31342" }]
localnet = false
magic_bytes = [68, 82, 75, 87]
datastore = "~/.local/share/dwow/dww/darkwow-testnet/p2p"
```

The `endpoint` key is not read by the wallet config loader and was removed above.
The wallet also needs an identity: export `WALLET_NAME=<section>` and pass
`--keys keys.toml` (or export `KEYS_FILE=keys.toml`).

## Step 4: Start dwowd

```bash
NODE_NAME=node0 dwowd -c dwowd_config.toml --keys keys.toml
```

Expected output:
```
[INFO] Initializing DarkWow node...
[INFO] Node is configured to run with PoW mining
[INFO] Initializing Validator
[INFO] Initializing Blockchain
...
[INFO] Blocks received: XXXX/XXXX
...
[INFO] Blockchain synced!
```

## Step 5: Start xmrig Mining

In a separate terminal:

```bash
xmrig -o stratum+tcp://127.0.0.1:31347 \
      -u YOUR_WALLET_ADDRESS \
      -a rx/0 \
      -t 1
```

The xmrig `-u` login is required by the protocol but ignored for rewards:
coinbase rewards always pay the node's declared `keys.toml` identity, so any
non-empty login string works.

When dwowd receives a connection from xmrig, you'll see:
```
[INFO] [RPC] Server accepted conn from tcp://127.0.0.1:XXXXX/
```

Mining progress:
```
[INFO] Mining block HASH for target: DIFFICULTY
[INFO] Mined block HASH with nonce: NONCE
```

If you see this error, it's normal (happens when a new block arrives and the
current mining task is cancelled):
```
[ERROR] Mining block HASH failed: Miner task stopped
```

## Step 6: Sync Wallet

After blocks are mined, sync your wallet to see DRKW tokens:

```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c dww_config.toml scan
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -c dww_config.toml wallet balance
```

After configuring the `[net] peers` entry from Step 3, `scan` pulls blocks over
P2P from that full node.

## Docker-Based Mining

The quickest way to get a mining node running is with the containerized testnet.
All builds and tests go through a single pipeline entry point:

```bash
cd contrib/docker/darkwow-testnet

# Local 3-node devnet (build + start + verify)
./test_pipeline.sh --mode native
./test_pipeline.sh --mode merge

# Join public testnet as a single node (build + validate + verify)
./test_pipeline.sh --mode join-native
./test_pipeline.sh --mode join-merge

# Join the public testnet for real (no verification — just launch)
./join-testnet.sh --mode native
./join-testnet.sh --mode merge
```

`test_pipeline.sh` is the single entry point for all builds and tests. Run
`./test_pipeline.sh --help` for full documentation of all 6 modes, phases,
and environment variables. Every phase runs sequentially — one thing at a time
for reproducible results.

`join-testnet.sh` launches the actual node without the test harness. Use it
after the pipeline passes. See `join-testnet.sh --help` for all options.

The node remembers peers across restarts via a persistent hostlist file in its
data directory — mount a volume to preserve it.

See the [darkwow-testnet README](https://github.com/PatrickMockridge/DarkWow/blob/linear-master/contrib/docker/darkwow-testnet/README.md) for full details.

## Troubleshooting

### RPC Connection Issues

If xmrig can't connect to dwowd:
1. Verify dwowd is running: `ss -tlnp | grep 31347`
2. Check stratum is enabled in dwowd config: `[network_config."darkwow-testnet".stratum_rpc]`

### Sync Issues

If dwowd won't sync:
1. Check peer connections: dwowd logs show `[INFO] Blocks received: X/XXXX`
2. Verify seeds are reachable

### Mining Not Starting

1. Ensure dwowd is fully synced before mining will produce blocks
2. Check dwowd logs for stratum connection from xmrig
3. Verify the node's mining key is declared: `NODE_NAME` set and `--keys keys.toml` passed

## File Locations

| Component | Path |
|-----------|------|
| dwowd binary | `target/release/dwowd` |
| dwow_wallet binary | `target/release/dwow_wallet` |
| dwowd config | `~/.config/dwow/dwowd_config.toml` or custom |
| dwow_wallet config | `~/.config/dwow/dww_config.toml` or custom |
| dwowd data | `~/.local/share/dwow/dwowd/darkwow-testnet/` |
| dwow_wallet wallet | `~/.local/share/dwow/dww/darkwow-testnet/wallet.db` |

## Common Commands

```bash
# Check wallet balance
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet wallet balance

# Scan for received commitments
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet scan

# Send a transfer (amount in base units; 1 DRKW = 100,000,000 base units)
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet transfer <amount_base_units> <asset-id> <recipient>

# Deploy a contract via Deployooor (deploy auth hex from `darkwow account generate`)
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet contract deploy <deploy_auth_hex> <wasm_path>
```

`transfer` and `contract deploy` broadcast automatically (deploy asks for
confirmation); do not pipe their output to `broadcast`. There is no
`contract list` subcommand — use `contract show <contract_id>`.

## Notes

- **Testnet DRKW has no value**: Tokens earned on testnet are for testing only.
- **docker compose vs test_pipeline.sh**: `docker compose up` gives a running
  stack; `test_pipeline.sh --mode <mode>` adds health checks, block production
  verification, and automated teardown.
