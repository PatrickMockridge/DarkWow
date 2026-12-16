# DarkWow Public Testnet Bootstrapping Plan

This page documents how to bootstrap the DarkWow public testnet — from a single
machine to a multi-machine LAN network to an internet-facing testnet with
external participants.

## How It Works

The P2P bootstrap is simple:

1. **Nodes connect to a seed** — any lilith seed works. DarkWow uses the public
   dark.fi lilith seeds (`lilith0.dark.fi:31340`, `lilith1.dark.fi:31340`) that
   are already configured in `dwowd_config.toml`.
2. **Nodes discover each other** — the seed maintains a hostlist keyed by network
   magic bytes (`[68, 82, 75, 87]` = "DRKW"). Nodes with matching magic bytes
   discover each other through the seed.
3. **Nodes mesh directly** — after discovery, nodes form direct P2P connections.
   The seed is only the rendezvous point; block and transaction propagation is
   peer-to-peer.
4. **Nodes mine and broadcast** — xmrig mines RandomX via local stratum. Found
   blocks propagate to all connected peers.

## Network Parameters

See [Network Types](../arch/network-types.md) for the full testnet configuration
(magic bytes, ports, difficulty, and block time).

## Phase 1: Single-Machine Validation

Start with the 3-container Docker setup to validate the full pipeline on one
machine before going multi-machine.

```bash
# From the repo root
docker compose -f contrib/docker/darkwow-testnet/docker-compose.yml up -d

# Wait for containers to start and mining to begin (~30s), then check block height.
# The default rpc_listen is tcp://127.0.0.1:31345 (raw TCP JSON-RPC); HTTP/1.1 is
# served only when the URL scheme is prefixed `http+` (e.g. http+tcp://127.0.0.1:31345).
# The curl commands below assume that http+tcp prefix is configured; otherwise send
# JSON-RPC over raw TCP.
curl -s http://127.0.0.1:31345 -X POST \
    -H 'Content-Type: application/json' \
    -d '{"method":"blockchain.get_height","params":[],"id":1}'

# Check P2P connections on node0 (p2p.get_info is a management-RPC method, port 31346)
curl -s http://127.0.0.1:31346 -X POST \
    -H 'Content-Type: application/json' \
    -d '{"method":"p2p.get_info","params":[],"id":1}'

# Tear down when done
docker compose -f contrib/docker/darkwow-testnet/docker-compose.yml down
```

**Success criteria:** All 3 containers running, blocks produced every ~120s, both
mining nodes at the same block height.

## Phase 2: Multi-Machine LAN

Deploy miners on spare machines across the LAN. No dedicated seed needed — the
miners use the public dark.fi lilith seeds for bootstrapping.

On each machine, first build or pull the image:

```bash
# Build from source
docker build -t darkwow-testnet:latest \
    -f contrib/docker/darkwow-testnet/Dockerfile .
```

Then start the miner:

```bash
docker run -d --name dwow-node --network=host \
    -e ROLE=dwowd \
    -e NETWORK=darkwow-testnet \
    -e NODE_ROLE=miner \
    -e NODE_NAME=node0 \
    -e P2P_PORT=31342 \
    -e RPC_PORT=31345 \
    -e STRATUM_PORT=31347 \
    -e MAGIC_BYTES=68,82,75,87 \
    -e MINING_THREADS=<cores> \
    -e THRESHOLD=3 \
    -e TARGET_BLOCK_TIME=120 \
    -e EXTERNAL_ADDR=<this-machine-ip>:31342 \
    -v /path/to/keys.toml:/run/config/keys.toml:ro \
    -v /data/dwowd:/root/.local/share/dwow/dwowd \
    darkwow-testnet:latest
```

Replace `<cores>` with the machine's CPU thread count and `<this-machine-ip>`
with the machine's LAN IP address.

### Verify the Mesh

```bash
# On any miner — check P2P connections via the management RPC (port 31346;
# requires the http+tcp scheme prefix for curl)
curl -s http://127.0.0.1:31346 -X POST \
    -H 'Content-Type: application/json' \
    -d '{"method":"p2p.get_info","params":[],"id":1}'

# Check block height — should be identical across all nodes
curl -s http://127.0.0.1:31345 -X POST \
    -H 'Content-Type: application/json' \
    -d '{"method":"blockchain.get_height","params":[],"id":1}'

# Check mining activity
docker logs dwow-node 2>&1 | grep -i "accepted\|new job"
```

If nodes show each other as peers and block height increases in lockstep, the
P2P mesh is working.

### Wallet Setup

**Declare the mining key in `keys.toml`.**

The entrypoint starts the node with `--keys /run/config/keys.toml`, and
`AccountManager::open()` reads section `[<NODE_NAME>].wallet_secret`; a missing file or
section is a hard error. There is **no** `WALLET_SECRET_FILE` env var and the node never
generates a keypair. Write the section from wherever the deployment holds the secret and
mount the file:

```bash
# keys.toml (mode 0600) contains:
#   [node0]
#   wallet_secret = "<64 hex chars>"
docker run -d --name dwow-node --network=host \
    -e ROLE=dwowd -e NETWORK=darkwow-testnet -e NODE_ROLE=miner -e NODE_NAME=node0 \
    -v /path/to/keys.toml:/run/config/keys.toml:ro \
    ... \
    darkwow-testnet:latest
```

Point the public-testnet profile at a **full node** before syncing. The wallet dials
peer+2 for GetTip/GetBlocks, so the URL names the node's P2P *base* port (31342 in the
reference deployment). A lilith seed (31340) is a hostlist rendezvous and serves no blocks.
The profile ships with `peers = []` and `localnet = false`; it does not fall back to
loopback or to the Docker overlay's TLS mode. Set in `~/.config/dwow/dww_config.toml`:

```toml
[network_config."darkwow-testnet".net]
peers = [{ url = "tcp+tls://<full-node-host>:31342" }]
localnet = false
```

```bash
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet scan
WALLET_NAME=node0 KEYS_FILE=keys.toml ./target/release/dwow_wallet -n darkwow-testnet wallet balance
```

`WALLET_NAME` selects the `keys.toml` section and `--keys`/`KEYS_FILE` names the
file; without both, the wallet fails with `WALLET_NAME not set` (or "no keys.toml
provided") before scanning.

If no public full node is known, use one of the testnet mining nodes from the
LAN setup above as the peer. The seed only helps miners find each other; it is
not a block source.

## Phase 3: Internet Expansion

Once the LAN mesh is confirmed, open the testnet to external participants.

### Option A: Port-Forward a Miner

Forward TCP port 31342 on one miner's router to its LAN IP. Set `EXTERNAL_ADDR`
to the public IP. External participants use that address as their seed.

### Option B: Run a Dedicated Public Seed

Deploy a lilith container on a machine with port forwarding:

```bash
docker run -d --name dwow-lilith --network=host \
    -e ROLE=lilith \
    -e NETWORK=darkwow-testnet \
    -e P2P_PORT=31340 \
    -e EXTERNAL_ADDR=<public-ip>:31340 \
    -e MAGIC_BYTES=68,82,75,87 \
    -v /data/lilith:/root/.local/share/dwow/lilith \
    darkwow-testnet:latest
```

External participants then set `SEED_ADDR=<public-ip>:31340`.

### External Participant Quick Start

**Recommended — use join-testnet.sh:**

```bash
# Native mining (solo)
./contrib/docker/darkwow-testnet/join-testnet.sh --mode native

# Merge mining with Monero testnet
./contrib/docker/darkwow-testnet/join-testnet.sh --mode merge
```

The script auto-detects your public IP and sets sensible defaults. See
`join-testnet.sh --help` for all options.

**Test the join before going live:**

```bash
# Verify the join works end-to-end before deploying for real
./contrib/docker/darkwow-testnet/test_pipeline.sh --mode join-native
./contrib/docker/darkwow-testnet/test_pipeline.sh --mode join-merge
```

Run `./test_pipeline.sh --help` for full documentation of all modes, phases,
and environment variables. The pipeline builds the image, validates config,
tests the seed fallback, and verifies mining — all sequentially, one phase
at a time, for reproducible results.

**Manual docker run:**

```bash
docker run -d --name dwow-node --network=host \
    -e ROLE=dwowd \
    -e NETWORK=darkwow-testnet \
    -e NODE_ROLE=miner \
    -e NODE_NAME=node0 \
    -e P2P_PORT=31342 \
    -e RPC_PORT=31345 \
    -e STRATUM_PORT=31347 \
    -e SEED_ADDR=lilith0.dark.fi:31340,lilith1.dark.fi:31340 \
    -e EXTERNAL_ADDR=<my-public-ip>:31342 \
    -e MAGIC_BYTES=68,82,75,87 \
    -e MINING_THREADS=<cores> \
    -e THRESHOLD=3 \
    -e TARGET_BLOCK_TIME=120 \
    -v /path/to/keys.toml:/run/config/keys.toml:ro \
    -v /data/dwowd:/root/.local/share/dwow/dwowd \
    darkwow-testnet:latest
```

The hostlist file at `/data/dwowd/hostlist.tsv` persists peer addresses across
restarts, so the node remembers peers it has connected to.

### Monitoring

- Health check: `curl http://<node>:31345 -X POST -H 'Content-Type: application/json' -d '{"method":"blockchain.get_height","params":[],"id":1}'` — works only with the `http+tcp://` scheme configured; otherwise send raw TCP JSON-RPC to `tcp://<node>:31345`
- Docker log rotation: configure `max-size` and `max-file` in the Docker daemon or use `--log-opt` on `docker run`
- Data backup: periodic snapshots of `/data/dwowd` and `/data/lilith`

## Phase 4: Merge Mining (Optional)

Once native mining is stable, add Monero merge mining for additional security
via Monero's hashrate. See [Merge Mining](merge-mining.md) for the full guide.

## Phase 5: Ongoing Operations

- **Contract deployments**: Deploy the extended contract suite (DEX, dao_escrow,
  stablecoin, etc.) to the live testnet. Promissory Note is already deployed
  at genesis — no deployment needed.
- **Block explorer**: Index the testnet with `bin/explorer/`
- **Faucet**: Distribute testnet DRKW to external participants
- **Documentation**: Publish live seed addresses and network status

## See Also

- [Running a Node](node.md) — Bare-metal node setup
- [Mining on Testnet](testnet-mining.md) — Solo mining with dwow_wallet
- [Merge Mining](merge-mining.md) — Monero merge mining with the finality gadget
- [Level 3: Containerized Localnet](../dev/testing/level-3-localnet.md) — Docker localnet architecture
- [Level 4: Containerized Devnet Node](../dev/testing/level-4-devnet.md) — Single-container devnet deployment
- [DarkWow Testnet Docker README](https://github.com/PatrickMockridge/DarkWow/blob/linear-master/contrib/docker/darkwow-testnet/README.md) — Full env var reference
