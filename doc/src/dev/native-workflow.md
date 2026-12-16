# Native Mining + Contract Workflow

Run a dwowd fullnode on the public DarkWow testnet, mine DRKW commitments with xmrig to
a local wallet, then deploy and interact with any of the 28+ repo smart contracts.
No Docker required — everything runs natively on the host.

This workflow is fully automated via `native-workflow.sh` and also documented
step-by-step below for manual runs.

## Prerequisites

- **Rust toolchain** (stable, via rustup)
- **Build dependencies** (clang, openssl, pkg-config, cmake)
- **xmrig** (RandomX CPU miner) — [xmrig.com/download](https://xmrig.com/download)
- **Built binaries:** `make` from the repo root
- **Config:** `bin/dwowd/dwowd_config.toml` with stratum enabled and `tcp+tls`
  in `active_profiles`

Check your config before starting:

```bash
grep -A2 'stratum_rpc' ~/.config/dwow/dwowd_config.toml | grep -q rpc_listen \
    && echo "stratum: OK" || echo "stratum: MISSING"
grep active_profiles ~/.config/dwow/dwowd_config.toml | grep -q tcp+tls \
    && echo "tcp+tls: OK" || echo "tcp+tls: MISSING"
```

## Quick Start (Automated)

```bash
# Run the full automated workflow
./contrib/docker/testnet-node/native-workflow.sh

# Skip xmrig (e.g., in CI or if mining separately)
SKIP_XMRIG=true ./contrib/docker/testnet-node/native-workflow.sh

# Verbose output
VERBOSE=true ./contrib/docker/testnet-node/native-workflow.sh
```

## Manual Step-by-Step

### 1. Build Everything

```bash
make
```

This compiles dwowd, dwow_wallet, and all 32 contract WASMs.

### 2. Start dwowd

```bash
NODE_NAME=node0 RUST_MIN_STACK=67108864 ./target/release/dwowd --network darkwow-testnet --keys keys.toml &
```

The daemon connects to public testnet seeds (`lilith0.dark.fi:31340`,
`lilith1.dark.fi:31340`), syncs the blockchain, and uses the key declared in
`keys.toml` section `[node0]` (`wallet_secret`). A missing `NODE_NAME`, `keys.toml`
file, or section is a hard error; no key is auto-generated or cached.

### 3. Wait for Sync

Poll the RPC until the chain height advances:

```bash
# RPC uses raw TCP JSON-RPC, not HTTP
exec 3<>/dev/tcp/127.0.0.1/31345
echo '{"method":"blockchain.get_height","params":[],"id":1}' >&3
cat <&3
exec 3>&-
```

Wait until `height` (returned as a JSON string) > 0. Peer count is available from
`p2p.get_info` on the management RPC at `127.0.0.1:31346`.

### 4. Set Up Wallet

Declare a `keys.toml` section for the wallet as described in
[Wallet Architecture](../arch/wallet.md). Use `-n darkwow-testnet` for the public
testnet.

### 5. Share the Mining Key

dwowd does not generate or persist a mining key. Declare the same `wallet_secret`
under a section in `keys.toml` for both the mining node and the wallet that should
spend its rewards:

```toml
[node0]
wallet_secret = "<64-char hex secret>"
```

The node reads section `NODE_NAME` (`NODE_NAME=node0`) and the wallet reads section
`WALLET_NAME` (`WALLET_NAME=node0`); pass `--keys keys.toml` or set `KEYS_FILE`.
There is no `mining_secret`/`mining_address` file and no `wallet import-secret`
command.

### 6. Start Mining

The Stratum login (`-u`) is required by the protocol but ignored for rewards:
coinbase rewards always pay the node's own declared identity. Pass any non-empty
login string:

```bash
xmrig -o stratum+tcp://127.0.0.1:31347 -u node0 -a rx/0 -t 1 --keepalive &
```

Adjust `-t` to the number of CPU threads you want to allocate.

### 7. Wait for Blocks

Mine until a few blocks are produced:

```bash
for i in $(seq 1 60); do
    HEIGHT=$(exec 3<>/dev/tcp/127.0.0.1/31345; echo '{"method":"blockchain.get_height","params":[],"id":1}' >&3; timeout 3 cat <&3 | grep -o '"height":"[0-9]*"' | cut -d'"' -f4)
    echo "Height: $HEIGHT"
    [ "$HEIGHT" -ge 5 ] && break
    sleep 10
done
```

### 8. Scan for Commitments

```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet scan
```

### 9. Check Balance

```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet wallet balance
```

### 10. Deploy a Contract (Example: Escrow)

Promissory Note is deployed at genesis — no need to deploy it. For other
contracts, use the standard deploy flow:

```bash
# Generate a deploy authority secret (prints hex to stdout), then deploy.
# contract deploy asks for confirmation and broadcasts automatically; do not pipe to broadcast.
DEPLOY_AUTH=$(darkwow account generate)
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet contract deploy "$DEPLOY_AUTH" ./src/contract/escrow/dwow_escrow_contract.wasm
```

### 11. Send a Transfer

```bash
# Self-transfer 100,000,000 base units (1 DRKW)
ADDR=$(WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet wallet address | tail -1)
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet transfer 100000000 DRKW "$ADDR"
```

`transfer` broadcasts automatically and prints the transaction as base64; do
not pipe it to `broadcast`, which reads raw serialized `dwow_serial` transaction
bytes from stdin.

Fees are dynamic: FeeV3 charges `gas × CF × tier × risk`, and DeployV1 adds a
flat storage fee of `wasm_kB × BASELINE_STORAGE`. Use `tx.calculate_fee` or the
wallet's fee builder; there is no fixed 42,000,000 DARK fee.

### 12. Invoke a Contract Function

```bash
# Invoke a function on a registered contract (--params takes inline JSON)
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet contract invoke <ContractId> <function> [--params '{...}']
```

## Contract Commands Reference

All 32 repo contracts are recognized by the wallet. Commands:

| Command | Description |
|---------|-------------|
| `contract deploy <deploy_auth> <wasm_path>` | Deploy a WASM contract |
| `contract show <contract_id>` | Show a deployed contract's metadata |
| `contract invoke <id> <function> [--params <json>]` | Call a contract function |
| `contract lock <secret>` | Lock a deployed contract (immutable) |

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `NETWORK` | `darkwow-testnet` | Blockchain network |
| `RPC_PORT` | `31345` | dwowd JSON-RPC port |
| `STRATUM_PORT` | `31347` | Stratum mining port |
| `MINING_THREADS` | `2` | xmrig thread count |
| `TARGET_HEIGHT` | `10` | Target block height for sync |
| `SKIP_XMRIG` | `false` | Skip xmrig start |
| `TIMEOUT` | `600` | Max seconds per wait loop |
| `VERBOSE` | `false` | Verbose output |

## Data Layout

| Path | Contents |
|------|----------|
| `~/.config/dwow/dwowd_config.toml` | dwowd configuration |
| `~/.local/share/dwow/dwowd/darkwow-testnet/` | Blockchain database |
| `~/.local/share/dwow/dww/darkwow-testnet/` | Wallet database |

## Troubleshooting

**dwowd won't start.** Check `RUST_MIN_STACK=67108864` is set (RandomX requires large
stack frames). Verify `dwowd_config.toml` has `tcp+tls` in active_profiles.

**No peers.** Seeds may be unreachable. Verify DNS: `nslookup lilith0.dark.fi`.
Check that `tcp+tls://0.0.0.0:31342` inbound is configured.

**No mining rewards.** Mining is competitive. On a public testnet, rewards arrive when
your node finds a block. Check `xmrig` output for accepted shares. Block reward follows
exponential decay from ~13.84 DRKW at height 1. The wallet must declare the same
`wallet_secret` section in `keys.toml` as the mining node.

**Contract deploy fails.** Fees are dynamic FeeV3 plus the DeployV1 storage fee — ensure your balance covers them.
Check that `dwow_promissory_note_contract.wasm` exists at `src/contract/promissory_note/` (built by `make contracts`).

**Wallet balance shows zero after mining.** Run `dwow_wallet scan` first — the wallet must
scan the blockchain to find commitments belonging to its keys.

**Port already in use.** Another `dwowd` process may be running. Check:
`ss -tlnp | grep -E '31345|31347|31342'`
