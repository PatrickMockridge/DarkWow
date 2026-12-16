# Concepts

## Transactions

Each *transaction* is an atomic state update containing several *contract calls*
organized in a tree.

A *contract call* is the call data and function ID that calls a specific
*contract function*.
Additionally associated with each call are proofs and signatures that
can be verified in any order.

```rust
{{#include ../../../src/tx/mod.rs:transaction}}
```

```rust
{{#include ../../../src/sdk/src/tx.rs:contractcall}}
```

The tree of structure for contract calls corresponds to invocation semantics,
but with the entire callgraph unrolled ahead of time.

## WASM VM

*Host* refers to the context which loads and calls the WASM contract code.

Contracts are compiled WASM binary code. The WASM engine is a sandboxed
environment with limited access to the host.

*WASM exports* are functions exported from WASM and callable by the WASM engine.

## Contract Sections

Contract operation is defined by *sections*. Each contract section is only
allowed to call certain [host functions](#host-functions).

**Example:** `exec()` may call `db_get()` but not `db_set()`, while `update()`
cannot call `db_get()`, but may call `db_set()`.

```rust
{{#include ../../../src/runtime/vm_runtime.rs:contract-section}}
```

For a list of permissions given to host functions, see the section [Host Functions](#host-functions).

## Contract Function IDs

Let $𝔽ₚ$ be defined as in the section [Pallas and Vesta](crypto-schemes.md#pallas-and-vesta).

A function reference is $\t{FuncRef} := (\t{ContractId}, \t{FunctionCode})$ with $\t{FunctionCode} = u8$; its $\t{FuncId}$ is the field element $\t{PoseidonHash}(\t{contract\_id}, \t{func\_code}) \in 𝔽ₚ$ (`src/sdk/src/crypto/func_ref.rs:35-46`).

## Host Functions

Host functions give access to the executing node context external to the local
WASM scope.

The current list of functions are:

| Host function | Permission | Description |
|---|---|---|
| `drk_log` | any section (no ACL check) | Emit a log message |
| `set_return_data` | Exec, Metadata | Used for returning data to the host |
| `db_init` | Deploy | Create a new database |
| `db_lookup` | Deploy, Exec, Metadata, Update | Lookup a database handle by name |
| `db_lookup_local` | Deploy, Exec, Metadata, Update | Lookup a transaction-local database handle |
| `db_set` | Deploy, Update | Set a value |
| `db_set_local` | Deploy, Update | Set a transaction-local value |
| `db_del` | Deploy, Update | Remove a key |
| `db_del_local` | Deploy, Update | Remove a transaction-local key |
| `db_get` | Deploy, Exec, Metadata | Read a value from a key |
| `db_get_local` | Deploy, Exec, Metadata | Read a transaction-local value |
| `db_contains_key` | Deploy, Exec, Metadata | Check if a given key exists |
| `db_contains_key_local` | Deploy, Exec, Metadata | Check a transaction-local key |
| `zkas_db_set` | Deploy | Insert a new ZK circuit |
| `get_object_bytes` | Deploy, Exec, Metadata | Read object bytes |
| `get_object_size` | Deploy, Exec, Metadata | Read object size |
| `merkle_add` | Update | Add a leaf to a merkle tree |
| `sparse_merkle_insert_batch` | Update | Insert a batch of leaves into the SMT |
| `merkle_anchor_add` | Update | Add a block-level Merkle anchor |
| `get_verifying_block_height` | Deploy, Exec, Metadata | Runtime verifying block height |
| `get_block_target` | Deploy, Exec, Metadata | Block target |
| `get_tx_hash` | Deploy, Exec, Metadata | Transaction hash |
| `get_tx_commitment` | Deploy, Exec, Metadata | Transaction commitment |
| `get_call_index` | Deploy, Exec, Metadata | Current call index |
| `get_blockchain_time` | Deploy, Exec, Metadata | Current blockchain (last block's) timestamp |
| `get_last_block_height` | Deploy, Exec, Metadata | Last block's height |
| `get_tx` | Deploy, Exec, Metadata | Current transaction |
| `get_tx_location` | Deploy, Exec, Metadata | Current transaction location |
| `get_block_hash` | Deploy, Exec, Metadata | Block hash by height |
| `emit_spend_hook` | Exec | Emit a spend hook |

