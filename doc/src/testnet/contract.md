# Custom Smart Contracts

> [!NOTE]
> **Two-Contract Architecture**: This fork uses NativeToken for consensus-critical
> operations (fees, block rewards) and PromissoryNote for DeFi token operations
> (transfers, mints, burns). Both replace the deprecated Money V1 and Money V2.

Users can deploy their own zero-knowledge contracts, written for the
DarkWow [zkVM][1], becoming anonymous engineers themselves!

More information about the smart contracts architecture can be found
[here][2].

## Devnet Testing

For testing contracts on the devnet, use the `dwow_wallet` command-line tool
with the `--network` flag. The darkwow-devnet Docker stack provides a
3-node local network with fast block times and full ZK proof generation.

```shell
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet --network darkwow-devnet contract deploy <secret_key_hex> path/to/contract.wasm [init_payload]
```

`contract deploy` takes `<deploy_auth_hex>` and `<wasm_path>` positionally (there is
no `--wasm` flag), plus an optional third positional init payload. It prints the
transaction and asks for confirmation, then broadcasts it automatically.
`WALLET_NAME` and `--keys`/`KEYS_FILE` supply the wallet identity.

See `contrib/docker/darkwow-devnet/` for the Docker devnet setup and test scripts.

## Hello World

For the purposes of this guide we are going to use the smart contract
template found [here][3]. It's a very simple smart contract simulating
a registration ledger, where users can create their membership keys and
register or remove themselves from it. Each user is represented as the
[poseidon hash][4] of their membership public key.

First, open another terminal, clone the template repository and enter
its directory:

```shell
$ git clone https://github.com/PatrickMockridge/DarkWow
$ cd smart-contract
```

We will use the provided Makefile to generate the contract WASM bincode
and its client. The Makefile uses [zkas][5], DarkWow's zero-knowledge
proof circuit compiler, to do this.

Running `make` will compile the ZK proof circuits that protect the
contract's privacy, build the WASM module that runs on the DarkWow
network, and build a command-line client for interacting with the
contract.

We first need to ensure the Makefile is configured so that it can find
the `zkas` binary. That might mean you need to modify the path shown
below.

```makefile
# Path to the zkas compiler (or just `zkas` if it's in your $PATH)
ZKAS = ../dwow/zkas
```

```shell
$ make

../dwow/zkas proof/membership_proof.zk -o proof/membership_proof.zk.bin
Wrote output to proof/membership_proof.zk.bin
cargo build --target=wasm32-unknown-unknown --release --lib
...
    Compiling membership v0.0.1 (/home/anon/smart-contract)
    Finished `release` profile [optimized + debuginfo] target(s) in 14.45s
cp -f target/wasm32-unknown-unknown/release/membership.wasm membership.wasm
cargo build --release --features=client --bin membership
...
Compiling membership v0.0.1 (/home/anon/smart-contract)
    Finished `release` profile [optimized + debuginfo] target(s) in 30.78s
cp -f target/release/membership membership
```

Now both the contract and its client are ready to use. Leave this
terminal open, as we will come back to it later in the guide. (`dwow_wallet` has **no interactive
shell** — every command is one-shot, `F-604` — so where this guide says "the wallet shell", run the
command directly.)

## Creating contracts

Each contract is controlled by a secret key, from which its Contract
ID derives. To deploy a smart contract, we first need to generate an
authority keypair using `darkwow account generate`, which prints a fresh
64-character hex secret to stdout:

```shell
$ darkwow account generate
{SECRET_KEY_HEX}
```

The Contract ID is derived from that key. In the rest of the guide, replace
`{SECRET_KEY_HEX}` with the one you generated and `{CONTRACT_ID}` with its
derived Contract ID.

> [!NOTE]
> The deploy authority secret key is shown as a hex string. Keep this
> secret safe - it's needed to deploy contracts and derive the contract ID.

The wallet has no `contract generate-deploy`, `contract list`, or
`contract export-data` subcommands and no interactive `dww>` shell. Use
`dwow_wallet contract deploy <auth_hex> <wasm_path>` to deploy and
`dwow_wallet contract show <contract_id>` to display a deployed contract's
metadata.

## Deploy transaction

Now that we have a contract authority, we can deploy the example
contract we compiled earlier using it. The deploy command takes the
hex-encoded secret key:

```shell
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet --network darkwow-devnet contract deploy {SECRET_KEY_HEX} ../smart-contract/membership.wasm
```

`contract deploy` prints the base64 transaction, asks for confirmation, and
broadcasts it itself; do not pipe it to `broadcast` (which reads raw serialized
`dwow_serial` transaction bytes from stdin, not base64 text).

> [!NOTE]
> The deploy transaction uses the Deployooor contract (function code `0x00`)
> to deploy WASM bincode on-chain. The contract ID is derived from the
> deploy authority's public key.

Now the transaction should be published to the network. When the transaction
is confirmed, `dwow_wallet contract show {CONTRACT_ID}` displays the stored
contract metadata (when the deployment carried a manifest).

We can redeploy the contract as many times as we want, as long as it's
not locked. There is no `contract list` or `contract export-data` command.

## Lock transaction

After we finished deploying our contract and don't require further code
changes, we can lock it. This will not allow further deployment
transactions, effectively locking the smart contract on-chain code. To
lock down the contract, execute:

```shell
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet --network darkwow-devnet contract lock {SECRET_KEY_HEX}
```

`contract lock` prints the transaction, asks for confirmation, and broadcasts it
itself; do not pipe it to `broadcast`. After the transaction has been
confirmed, the contract is locked on-chain; there is no `contract list`
command to display a lock-status table.

## Interacting with the smart contract

Now that the contract code is set on-chain and cannot be modified
further, let's interact with it using its client!

### Registration

Let's go to the contract client terminal, and create our membership
keys:

```shell
$ ./membership generate
Secret key: {IDENTITY_SECRET_KEY}
Public key: {IDENTITY_PUBLIC_KEY}
```

> Note: This is a very basic example client so secret keys are used
> as plaintext for simplicity. Do not run this in a machine with
> commands history or in a hostile environment where your secret key
> can be exposed.

Now we can create our `register` call using our membership secret
key:

```shell
$ ./membership register {CONTRACT_ID} {IDENTITY_SECRET_KEY} > register.call
```

Now we generate the actual registration transaction, attach a fee to it and broadcast it to
the network. **`tx-from-calls` does not exist** (`F-604`). Use the generic
`dwow_wallet contract invoke <contract_id> register --params '{...}'` path: it builds
the call from the manifest, appends the fee, asks for confirmation, and broadcasts.

After the transaction has been confirmed, our membership commitment
will exist in our contract registry.

### Deregistration

To remove ourselves from the registry, we create a `deregister` call
with the contract client:

```shell
$ ./membership deregister {CONTRACT_ID} {IDENTITY_SECRET_KEY} > deregister.call
```

Then, we build the actual deregistration transaction again, attach its
fee and broadcast it to the network with
`dwow_wallet contract invoke <contract_id> deregister --params '{...}'`
(confirmation prompt, then automatic broadcast).

When the transaction gets confirmed, our membership commitment will
not exist in our contract registry.

## Contract Invocation with ZK Proofs

For contracts requiring ZK proofs, use the `contract invoke` command:

```shell
WALLET_NAME=node0 KEYS_FILE=keys.toml dwow_wallet --network darkwow-devnet contract invoke {CONTRACT_ID} InitializeV1 --params '{"...":"..."}' [--recipient <address>]
```

`--params` takes an inline JSON string, not a JSON filename, and `--recipient`
is a flag rather than a positional argument. The command prints the
transaction, asks for confirmation, and broadcasts it automatically; do not
pipe it to `broadcast`. Invocation uses the wallet's generic manifest/prover
path (not a `ContractHarness` runtime).

## Testing with Devnet

> **See [Level 2: Heavyweight Tests](../dev/testing/level-2-heavyweight.md)** for
> the full heavyweight pipeline including `HeavyweightPipeline`, `ContractHarness`,
> and five-node harness tests. For the complete four-level testing taxonomy, see
> [Testing Overview](../dev/testing/overview.md).

To test contracts on the devnet with full ZK proof generation:

```bash
# Run contract integration tests
cargo test --release -p dwowd -- contract_integration

# Run five-node harness tests (mining, uncle mechanism)
cargo test --release -p dwowd --lib -- linear_five_node::tests
```

### Extending the smart contract client

The template client is barebones and doesn't provide us with a way to
view the on chain records of our registry. For that purpose we can
create a new small program, or extend the client to support this
functionality. Following you will find example code for retrieving
a smart contract's on-chain records from the [JSON-RPC][6] server in
`dwowd` which we can use to list our registry records:

{{#tabs }}
{{#tab name="Rust" }}
```rust
// Parse Contract ID
let contract_id = match ContractId::from_str(&args.contract_id)?;

// Initialize an rpc client
let rpc_client = RpcClient::new(args.endpoint, executor.clone()).await?;

// Create the request params
let params = JsonValue::Array(vec![
    JsonValue::String(contract_id.to_string()),
    JsonValue::String(String::from("smart-contract-members")),
]);

// Execute the request. With a second string argument the handler returns the
// contract's base64-encoded data as a top-level String (the key is ignored).
let req = JsonRequest::new("blockchain.get_contract_state_linear", params);
let rep = rpc_client.request(req).await?;

// Parse response
let bytes = base64::decode(rep.get::<String>().unwrap()).unwrap();
let members: BTreeMap<Vec<u8>, Vec<u8>> = deserialize(&bytes)?;

// Print records
println!("{contract_id} members:");
if members.is_empty() {
    println!("No members found");
} else {
    let mut index = 1;
    for member in members.keys() {
        let member: pallas::Base = deserialize(member)?;
        println!("{index}. {member:?}");
        index += 1;
    }
}
```
{{#endtab }}
{{#tab name="Python" }}
```python
import json
import socket

payload = json.dumps({
    "jsonrpc": "2.0",
    "method": "blockchain.get_contract_state_linear",
    "params": [contract_id, "smart-contract-members"],
    "id": 1,
})

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.connect((host, port))
    sock.sendall((payload + "\n").encode("utf-8"))

    response = b""
    while True:
        chunk = sock.recv(1)
        if not chunk or chunk == b"\n":
            break
        response += chunk

    print(json.loads(response.decode("utf-8")))
```
{{#endtab }}
{{#endtabs }}

`blockchain.get_contract_state_linear` expects a base58 contract ID. Without a
second string argument it returns `{contract_id, data (base64), exists}`; with a
string argument it ignores the key and returns the contract's data as a top-level
base64 string.

[1]: ../zkas/zkvm.md
[2]: ../arch/sc/sc.md
[3]: https://github.com/PatrickMockridge/DarkWow
[4]: ../spec/crypto-schemes.md#poseidonhash-function
[5]: ../zkas/zkas.md
[6]: ../clients/dwowd_jsonrpc.md
