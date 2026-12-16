# dwowd JSON-RPC API

dwowd exposes a JSON-RPC 2.0 API over raw TCP using JSON lines by default.
`rpc_listen` defaults to `tcp://127.0.0.1:31345` on testnet (28345 devnet);
HTTP `POST` with `Content-Type: application/json` is used only when the listen
URL uses the `http+tcp://` scheme. The default RPC port depends on network:

**Scope:** this page documents the main JSON-RPC surface. dwowd also
serves two protocol-specific endpoints on the same port family: a **Stratum
server** for miner login/submit and a **merge-mining server** — both listed
at the end of this page.

| Network | RPC Port |
|---------|----------|
| `darkwow-devnet` | 28345 |
| `darkwow-testnet` | 31345 |

Requests follow standard JSON-RPC 2.0 format:

```json
{"jsonrpc": "2.0", "method": "<method>", "params": [...], "id": 1}
```

---

## Blockchain Methods

### blockchain.get_sync_state

Returns the current sync state of the node. Reads `SyncState` from an
`AtomicU8` — no chain state dependency. Scripts use this to query sync
readiness instead of inferring from height. Possible values:
`CaughtUp` (code 2 — within range of tip, the miner may mine) and `Behind`
(code 3 — initializing, pulling blocks, behind peers, or waiting for
genesis; the miner pauses).

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.get_sync_state", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"sync_state": "CaughtUp", "sync_state_code": 2}, "id": 1}
```

### blockchain.get_target

Returns the current proof-of-work target.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.get_target", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"target": "4294967295"}, "id": 1}
```

### blockchain.get_height

Returns the current blockchain height (number of mined blocks).

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.get_height", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"height": "15234"}, "id": 1}
```

### blockchain.last_confirmed_block

Returns `[height, merkle_root_hex]` for the most recently confirmed block, with
the height encoded as a string.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.last_confirmed_block", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": ["15234", "<merkle_root_hex>"], "id": 1}
```

### blockchain.get_block_linear

Returns a block by height in the linear (Uncle Merkle) chain.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.get_block_linear", "params": [15200], "id": 1}
// <-- {"jsonrpc": "2.0", "result": "{\"header\":{...},\"transactions\":[...]}", "id": 1}
```

### blockchain.get_contract_state_linear

Returns stored contract data (the WASM blob) for a base58-encoded 33-byte contract
id. A second string argument is accepted but its value is ignored: when present
the result is a base64 string of the contract data, otherwise an object with
`contract_id`, `data` (base64) and `exists`. No block height is read; the lookup
is `get_contract_data(contract_id)`.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.get_contract_state_linear", "params": ["<base58_contract_id>"], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"contract_id": "<base58_contract_id>", "data": "base64...", "exists": true}, "id": 1}
```

### blockchain.get_cumulative_supply

Returns the cumulative commitment supply at the current height. Used for supply audit.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.get_cumulative_supply", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"height": "15234", "total_supply": 10500000000000, "cumulative_value_commit": "base64...", "cumulative_blind": "base64..."}, "id": 1}
```

### blockchain.subscribe_blocks

Registers a subscription using subscriber method `blockchain.subscribe_blocks`;
no initial reply is written. No block notification producer is currently wired,
so no notifications are emitted.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.subscribe_blocks", "params": [], "id": 1}
```

### blockchain.lookup_zkas

Stub. Takes one string parameter (`[contract_id]`) and always returns an empty
array; ZK binaries are embedded client-side in the wallet.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.lookup_zkas", "params": ["<contract_id>"], "id": 1}
// <-- {"jsonrpc": "2.0", "result": [], "id": 1}
```

### blockchain.get_tx

Stub. Returns `null`; transaction lookup by hash is not implemented.

```json
// --> {"jsonrpc": "2.0", "method": "blockchain.get_tx", "params": ["tx_hash_hex"], "id": 1}
// <-- {"jsonrpc": "2.0", "result": null, "id": 1}
```

---

## Transaction Methods

### tx.submit_linear

Submits a linear-chain transaction for inclusion in the next block.

```json
// --> {"jsonrpc": "2.0", "method": "tx.submit_linear", "params": ["base64encodedTX"], "id": 1}
// <-- {"jsonrpc": "2.0", "result": "txHash...", "id": 1}
```

### tx.simulate

Performs structural validation only: decodes the base64/JSON transaction and
returns `false` for a coinbase or empty transaction, otherwise `true`. It does
not verify ZK proofs or execute state transitions, and the transaction is not
included in a block.

```json
// --> {"jsonrpc": "2.0", "method": "tx.simulate", "params": ["base64encodedTX"], "id": 1}
// <-- {"jsonrpc": "2.0", "result": true, "id": 1}
```

### tx.calculate_fee

Calculates the recommended transaction fee based on recent block fee data.

```json
// --> {"jsonrpc": "2.0", "method": "tx.calculate_fee", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"fee": 42000000, "utilization": 0.35, "blocks_sampled": 12}, "id": 1}
```

---

## Contract Methods

### contract.invoke

Builds calldata for a smart contract function; it does not broadcast a
transaction. Params are an object with `contract_id`, `function`, optional
`params` and `dry_run`. The response wraps `result` (`selector`, `calldata_len`,
`calldata`, `message`) with `contract_id`, `function`, `transaction_id: null`
and `status` (`"simulated"` or `"not_broadcast"`).

```json
// --> {"jsonrpc": "2.0", "method": "contract.invoke", "params": {"contract_id": "dao_escrow", "function": "InitializeV1", "params": {}, "dry_run": true}, "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"contract_id": "dao_escrow", "function": "InitializeV1", "result": {"selector": 0, "calldata_len": 1, "calldata": "<base64_calldata>", "message": "Dry run complete - no transaction broadcast"}, "transaction_id": null, "status": "simulated"}, "id": 1}
```

### contract.deploy

Deploys a new smart contract. Available only in `darkwow-devnet` mode.
Requires `wasm` (base64) and `contract_id` (base58); it writes the WASM blob to
the store directly and returns `contract_id`, `wasm_size` and `status`.

```json
// --> {"jsonrpc": "2.0", "method": "contract.deploy", "params": {"wasm": "base64...", "contract_id": "<base58_contract_id>"}, "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"contract_id": "<base58_contract_id>", "wasm_size": 12345, "status": "deployed"}, "id": 1}
```

---

## Miner Methods

### miner.mine_linear

Mines a block using the linear (Uncle Merkle) consensus. Available only in
localnet mode (`mining_easy`) when the node is `CaughtUp`. Takes
`[recipient_base58, reward_value]`; the caller's recipient and reward are
ignored (the node mines to its declared key and schedule reward). On public
testnet, mining is handled via the Stratum protocol (see
[Stratum Protocol](../arch/consensus/stratum.md)).

```json
// --> {"jsonrpc": "2.0", "method": "miner.mine_linear", "params": ["<recipient_base58>", 0], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"block_hash": "<hex>", "height": "15235"}, "id": 1}
```

---

## Miscellaneous Methods

### ping

Health check. Returns `"pong"`.

```json
// --> {"jsonrpc": "2.0", "method": "ping", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": "pong", "id": 1}
```

### clock

Returns the node's wall clock time.

```json
// --> {"jsonrpc": "2.0", "method": "clock", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": 1720000000, "id": 1}
```

---

## Management API

The management API runs on a separate RPC port (default: 28346 for devnet,
31346 for testnet). These methods control the node's networking and accounts.

### dnet.switch

Enables or disables dnet network-debug events (`p2p.dnet_enable`/`dnet_disable`);
it does not start or stop the P2P network.

```json
// --> {"jsonrpc": "2.0", "method": "dnet.switch", "params": [true], "id": 1}
// <-- {"jsonrpc": "2.0", "result": true, "id": 1}
```

### dnet.subscribe_events

Registers a subscription using subscriber method `dnet.subscribe_events`; no
initial reply is written.

```json
// --> {"jsonrpc": "2.0", "method": "dnet.subscribe_events", "params": [], "id": 1}
```

### p2p.get_info

Returns P2P channel and outbound-slot information.

```json
// --> {"jsonrpc": "2.0", "method": "p2p.get_info", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"channels": [...], "outbound_slots": [...]}, "id": 1}
```

### accounts.show

Displays the node's single declared account.

```json
// --> {"jsonrpc": "2.0", "method": "accounts.show", "params": [], "id": 1}
// <-- {"jsonrpc": "2.0", "result": {"address": "...", "public": "<hex>"}, "id": 1}
```

---

## Stratum Server

Miners connect over Stratum for PoW work distribution. The two methods are
`login` and `submit` (`bin/dwowd/src/rpc/stratum.rs`). See
[Stratum Protocol](../arch/consensus/stratum.md) for the full protocol.

---

## Merge-Mining Server

Merge-mining pools use three methods (`bin/dwowd/src/rpc/mm_rpc.rs`):

| Method | Description |
|--------|-------------|
| `merge_mining_get_chain_id` | Returns this chain's merge-mining chain ID. |
| `merge_mining_get_aux_block` | Returns a template auxiliary block to merge-mine. |
| `merge_mining_submit_solution` | Submits a merge-mined solution for validation. |

---

## Error Codes

| Code | Meaning |
|------|---------|
| -32700 | Parse error |
| -32600 | Invalid request |
| -32601 | Method not found |
| -32602 | Invalid params |
| -32603 | Internal error |

## See Also

- [dwowd Daemon Documentation](../dwowd.md)
- [Stratum Protocol](../arch/consensus/stratum.md)
- [Testing Overview](../dev/testing/overview.md)
