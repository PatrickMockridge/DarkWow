# Compiling and Running a Node

> **See also:** [Level 4: Containerized Devnet Node](../dev/testing/level-4-devnet.md)
> for running a Docker-based devnet node across multiple machines on LAN or internet.

This guide covers setting up and running a DarkWow testnet node. For a quick
start with simple shell scripts, see the [Quick Start](#quick-start) section.
For detailed manual configuration, continue reading below.

> **Conda Users**: If using conda environments, run `conda deactivate` before running DarkWow binaries. Conda's Python and library paths may conflict with DarkWow's native dependencies. See [Using dnet](../learn/dchat/network-tools/using-dnet.md) for venv setup.

## Overview

This tutorial will cover the three DarkWow blockchain components and
their current features. The components covered are:

* `dwowd` is the DarkWow fullnode. It validates blockchain
transactions and stays connected to the p2p network.
* `dwow_wallet` is a CLI wallet. It provides an interface to smart contracts
such as NativeToken and PromissoryNote, manages our keys and commitments, and scans the
blockchain to update our balances.
* `xmrig` is the mining daemon used in DarkWow. Connects to `dwowd`
over its `Stratum` RPC, and requests new block headers to mine.

The config files for `dwowd` and `dwow_wallet` are sectioned into three
parts, each marked `[network_config]`. The sections look like this:

* `[network_config."darkwow-testnet"]`
* `[network_config."mainnet"]`
* `[network_config."localnet"]`

At the top of each daemon config file, we can modify the network being
used by changing the following line:

```toml
# Blockchain network to use
network = "darkwow-testnet"
```

This enables us to configure the daemons for different contexts, namely
mainnet, testnet and localnet. Mainnet is not active yet. Localnet can
be setup by following the instructions [here](#local-development-and-custom-testnets). The
rest of this tutorial assumes we are setting up a testnet node.

## Supported entry points

> **The `contrib/testnet/` scripts are legacy and not maintained.** They pass
> `--network testnet`, which the binary rejects (`main.rs` accepts `darkwow-devnet` or
> `darkwow-testnet`), and they use old `darkfid` paths. Do not use
> `setup.sh`/`start.sh`/`docker-compose` from that directory.

- **A node on the public testnet:** `darkwow node --role observer --identity <section> --keys keys.toml`
  (or `--role miner` to mine; likewise `--role genesis`). The top-level CLI execs `dwowd` with the role's flags.
  `--keys` is required — without it `dwowd` fails with "No --keys keys.toml provided".
- **The containerized localnet/devnet pipeline:**
  `contrib/docker/darkwow-testnet/test_pipeline.sh` is the only entry point for that
  pipeline (see [Level 3](../dev/testing/level-3-localnet.md) and
  [Level 4](../dev/testing/level-4-devnet.md)).
- **Manual configuration:** continue below.

### Manual Setup

If you prefer manual configuration, continue with the sections below.

Since this is still an early phase, we will not be installing any of
the software system-wide. Instead, we'll be running all the commands
from the git repository, so we're able to easily pull any necessary
updates.

Refer to the main [DarkWow](../start-here.md#developer-quick-start) page for instructions
on how to install Rust and necessary deps. Skip last step of the build
process, as you don't need to compile all binaries of the project.

Once you have the repository in place, and everything is installed, we
can compile the `dwowd` node and the `dwow_wallet` wallet CLI:

```shell
$ make dwowd dwow_wallet

...
make -C bin/dwowd \
        PREFIX="/home/anon/.cargo" \
        CARGO="cargo" \
        RUST_TARGET="x86_64-unknown-linux-gnu" \
        RUSTFLAGS=""
make[1]: Entering directory '/home/anon/dwow/bin/dwowd'
RUSTFLAGS="" cargo build --target=x86_64-unknown-linux-gnu --release --package dwowd
...
   Compiling dwowd v0.5.0 (/home/anon/dwow/bin/dwowd)
    Finished `release` profile [optimized] target(s) in 4m 19s
cp -f ../../target/x86_64-unknown-linux-gnu/release/dwowd dwowd
cp -f ../../target/x86_64-unknown-linux-gnu/release/dwowd ../../dwowd
make[1]: Leaving directory '/home/anon/dwow/bin/dwowd'
make -C bin/dww \
        PREFIX="/home/anon/.cargo" \
        CARGO="cargo" \
        RUST_TARGET="x86_64-unknown-linux-gnu" \
        RUSTFLAGS=""
make[1]: Entering directory '/home/anon/dwow/bin/dww'
RUSTFLAGS="" cargo build --target=x86_64-unknown-linux-gnu --release --package dwow_wallet
...
   Compiling dwow_wallet v0.5.0 (/home/anon/dwow/bin/dww)
    Finished `release` profile [optimized] target(s) in 2m 16s
cp -f ../../target/x86_64-unknown-linux-gnu/release/dwow_wallet dwow_wallet
cp -f ../../target/x86_64-unknown-linux-gnu/release/dwow_wallet ../../dwow_wallet
make[1]: Leaving directory '/home/anon/dwow/bin/dww'
```

This process will now compile the node and the wallet CLI tool.
When finished, we can begin using the network. Run `dwowd` and `dwow_wallet`
once so their config files are spawned on your system. These config files
will be used to `dwowd` and `dwow_wallet`.

Please note that the exact paths may differ depending on your local setup.

```shell
$ ./dwowd

Config file created in "~/.config/dwow/dwowd_config.toml". Please review it and try again.
```

```shell
$ ./dwow_wallet wallet initialize

Config file created in "~/.config/dwow/dww_config.toml". Please review it and try again.
```

(The command that stood here was `dwow_wallet interactive` — there is no such command, `F-604`.
Any `dwow_wallet` invocation creates the config on first run and exits; the message comes from the
config loader, not from a shell.)

## Running

### Using Tor

DarkWow supports Tor for network-level anonymity. To use the testnet over
Tor, you'll need to make some modifications to the `dwowd` config
file.

For detailed instructions and configuration options on how to do this,
follow the [Tor Guide](../misc/nodes/tor-guide.md#configure-network-settings).

### Wallet initialization

Now it's time to initialize your wallet. For this we use `dwow_wallet`, a separate
wallet CLI which is created to interface with the smart contract used
for payments and swaps.

First, you need to set the wallet password in the `dwow_wallet` config. Open
your config file in a text editor (the default path is
`~/.config/dwow/dww_config.toml`). Edit the `[network_config.darkwow-testnet]`
section (there is no `[network_config."testnet"]` section in the shipped config)
and set `wallet_pass`, or export `DWOW_WALLET_PASS`; there is no `changeme`
default read.

```toml
[network_config."darkwow-testnet"]
wallet_pass = "YOUR_PASSWORD"
```

Initialize the wallet database schema. The wallet has no keygen/import step: it
derives its identity from the `keys.toml` section selected by `--keys`/`KEYS_FILE`
and `WALLET_NAME`, and hard-errors without them. Run with `WALLET_NAME=<section>`
and `--keys <keys.toml>` (or `KEYS_FILE`). See
[Wallet Architecture](../arch/wallet.md) for details. Use
`-c bin/dww/dww_config.toml -n localnet` for localnet configuration.

### dwowd

Now that `dwowd` configuration is in place, run it with `NODE_NAME=<section>`
and `--keys keys.toml`. `dwowd` resolves the declared key for block validation
from that section and begins syncing the blockchain; a missing file or section
is a hard error, and no key is synthesized or cached.

```shell
$ NODE_NAME=node0 ./dwowd --keys keys.toml

[INFO] Initializing DarkWow node...
[INFO] Node is configured to run with fixed PoW difficulty: 1
[INFO] Initializing a DarkWow daemon...
[INFO] Initializing Validator
[INFO] Initializing Blockchain
[INFO] Deploying native WASM contracts
[INFO] Deploying NativeToken Contract with ContractID DgmXpuU1EcM54E8GuNTAkBUThcCoYzGN5kRCNXA4cPtw
[INFO] Successfully deployed NativeToken Contract
[INFO] Deploying WASM contract with ContractID 21LYoifepcySKhyDA1vzxRDWGHyDizPQ8f11zSqhep7t
...
```

As its syncing, you'll see periodic messages like this:

```shell
...
[INFO] Blocks received: 4020/4763
...
```

This will give you an indication of the current progress. Keep it running,
and you should see a `Blockchain synced!` message after some time.

### Miner

It's not necessary for broadcasting transactions or proceeding with the
rest of the tutorial (`dwowd` and `dwow_wallet` handle this), but if you want
to help secure the network, you can participate in the mining process
by running an `xmrig` mining daemon. In this example we will build
`xmrig` from its respective source code repository. Make sure you are
not in the DarkWow repository folder as we are going to retrieve
external repos.

First, install its [dependencies][1], retrieve its repo and checkout
the latest release tag:

```shell
$ git clone --recursive https://github.com/xmrig/xmrig
$ cd xmrig
$ git checkout $(git describe --tags "$(git rev-list --tags --max-count=1)")
```

Now we can build it:

```shell
$ mkdir build
```

If you have already build `xmrig` above command will fail as folder
already exists, so just continue to next ones:

```shell
$ cd build
$ cmake ..
$ make -j$(nproc)
```

The binary now exists in the current directory. Make sure you enable
the `Stratum` RPC endpoint that will be used by `xmrig` in `dwowd`
config:

```toml
[network_config."darkwow-testnet".stratum_rpc]
rpc_listen = "tcp://127.0.0.1:31347"
```

> Note:
>
> If you are not on the same network as the `dwowd` instance you
> are using, you must configure and use `tcp+tls` for the RPC
> endpoints, so your traffic is not plaintext, as it contains your
> wallet address used for the block rewards.

The `xmrig` login (`-u`) is required by the Stratum protocol but is ignored for
rewards: coinbase rewards always pay the node's own declared identity
(`MiningRecipient::from_account`), and a non-empty login is logged with a warning.
To spend the rewards, declare the same secret in a wallet `keys.toml` section and
run the wallet with `WALLET_NAME=<section>` and `--keys keys.toml` (or
`KEYS_FILE`) to obtain its address:

```shell
$ WALLET_NAME=node0 ./dwow_wallet --keys keys.toml wallet address

{YOUR_DARKWOW_WALLET_ADDRESS}
```

> **Docker key declaration**: When running a Docker-based node, declare the node's
> key in `keys.toml` mounted at `/run/config/keys.toml` and set `NODE_NAME` to its
> section name (`[<NODE_NAME>] wallet_secret`). There is no
> `WALLET_SECRET_FILE`/`WALLET_ADDRESS` key pre-seeding path; the
> darkwow-testnet entrypoint always starts `darkwow node ... --keys
> /run/config/keys.toml`. Coinbase rewards pay the declared node identity.
> See the [darkwow-testnet README](https://github.com/PatrickMockridge/DarkWow/blob/linear-master/contrib/docker/darkwow-testnet/README.md#wallet-setup)
> for the Docker setup.

Refer to [xmrig optimizations guide][2] to fully configure your system
for maximum mining performance. Start `dwowd` as usual and then start
`xmrig`, specifying retries setup, how many threads to mine and for
which wallet:

```shell
$ ./xmrig -u x+1 -r 1000 -R 20 -o 127.0.0.1:31347 -t {XMRIG_THREADS} -u {YOUR_WALLET_ADDRESS}
```

> Note: All miners should use the lowest possible resources so other
> people can mine blocks to retrieve `DRKW` for testing.

In `dwowd`, you should see a notification like this:

```shell
...
[INFO] [RPC-STRATUM] Got login from {YOUR_DARKWOW_WALLET_ADDRESS} ({AGENT_INFO})
...
```

This means that `dwowd` and `xmr` are connected over the `Stratum`
RPC and `xmrig` can start mining. You will see log messages like these:

```shell
...
[INFO] Created new block template for wallet: address=DZns...rKkf, spend_hook=-, spend_hook=-, user_data=-
[INFO] [RPC-STRATUM] Created new mining job for client 091e...9d71: 26d6...8a3c
[INFO] [RPC-STRATUM] Got solution submission from client 091e...9d71 for job: 26d6...8a3c
[INFO] Appended proposal 6188...e623c
[INFO] Proposing new block to network
...
```

To stop mining you can `^C` `xmrig` anytime to quit it or press `p` to
pause mining.

### Wallet sync

**There is no `interactive` mode.** This section drove a `dww>` shell — `dwow_wallet interactive`,
then `subscribe` at the prompt — and no such command or prompt exists: `dwow_wallet` is a one-shot
binary and its command enum has no `Interactive` variant (`F-604`). Everything below ran in that
shell; the equivalent is a sequence of one-shot commands, and a background process if you want to
keep receiving blocks.

The public-testnet profile ships with `peers = []`; before syncing or scanning,
configure `[network_config."darkwow-testnet".net]` in the wallet config with a
full node peer, for example
`peers = [{ url = "tcp+tls://<full-node-host>:31342" }]`. Every key-bearing
command also needs `WALLET_NAME=<section>` and `--keys <keys.toml>` (or
`KEYS_FILE`).

Initialise the wallet database, then keep it in step with the chain:

```shell
$ WALLET_NAME=node0 KEYS_FILE=keys.toml ./dwow_wallet -n darkwow-testnet wallet initialize
$ WALLET_NAME=node0 KEYS_FILE=keys.toml ./dwow_wallet -n darkwow-testnet sync init
$ WALLET_NAME=node0 KEYS_FILE=keys.toml ./dwow_wallet -n darkwow-testnet scan
```

`scan` walks the chain against the wallet's subscribed set and inserts what belongs to it — this is
the step the shell's `subscribe` was doing, and it reports as it goes. Run it again after the chain
advances, or run the daemon to have blocks scanned as they arrive:

```shell
$ WALLET_NAME=node0 KEYS_FILE=keys.toml ./dwow_wallet -n darkwow-testnet daemon
$ WALLET_NAME=node0 KEYS_FILE=keys.toml ./dwow_wallet -n darkwow-testnet sync status
```

A wallet that has not scanned reports a zero balance; `dwow_wallet wallet balance` (with the same
`WALLET_NAME`/`KEYS_FILE` identity) is a summary of what has been scanned, not of the chain.


## Local Development and Custom Testnets

For local (non-testnet) development, see the [Local Devnet Setup](../localnet-dev.md) guide.

For setting up a standalone testnet (DIY public testnet), see
[Bootstrapping a Testnet](bootstrapping.md), which covers phased network
deployment from single-machine Docker to internet-scale multi-node networks.

[1]: https://xmrig.com/docs/miner/build
[2]: https://xmrig.com/docs/miner/randomx-optimization-guide
