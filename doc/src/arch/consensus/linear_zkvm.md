# Linear ZKVM Architecture

> **Note:** This document describes the implemented ZK proof verification and
> WASM execution on the linear chain. There are no `linear_wasm_adapter.rs`,
> `contract_store.rs`, or `linear_simple_db.rs` files and no
> `ContractStoreAccess`, `SimpleDbAccess`, or `BlockchainAccess` traits; execution
> uses the single `RuntimeBackend` trait implemented for `TxBackend`
> (`src/linear/src/execution.rs`).

How ZKVM functionality works on the linear blockchain architecture.

## Context

The linear blockchain runs ZK proof verification and full WASM contract execution.
Proof verification lives in `src/linear/src/zk_verifier.rs`; WASM execution uses
`dwow_core::runtime::vm_runtime::Runtime` through `src/linear/src/execution.rs`.

## ZKVM Components

| Component | File | Purpose |
|-----------|------|---------|
| `verify_core_tx_with_tables` / `verify_single_tx` / `load_zkbin` / `decode_and_reconcile` | `src/linear/src/zk_verifier.rs` | ZK proof verification for linear chain |
| `Runtime::new()` | `src/runtime/vm_runtime.rs` | Creates WASM runtime for contract execution |
| `RuntimeBackend` / `BackendPtr` | `src/runtime/vm_runtime.rs` | Single trait for contract storage, state DB, and chain queries; implemented by `TxBackend` in `src/linear/src/execution.rs` |

## Verification Architecture

### Witness-Based Verification

There is no `zkbin_data` field on `Block` and no `derive_vk()` function. Each
non-coinbase transaction carries a witness containing the prover's core
transaction (`dwow_core::tx::Transaction`: calls, proofs, `tx_commitment`,
nullifiers).

- `decode_and_reconcile` (`zk_verifier.rs:71-165`) decodes the witness and
  reconciles calls, nullifiers, and `tx_commitment` against the chain transaction;
  mismatches are rejected.
- `verify_core_tx_with_tables` (`zk_verifier.rs:288-357`) loads each
  `(contract_id, namespace)` zkbin from the contracts sled tree via `load_zkbin`
  (`store.get_contract_data`, `zk_verifier.rs:178-202`), calls `verify_zkp`, and
  checks the proof's `tx_binding` against `core_tx.tx_commitment`.
- Block acceptance also executes contract WASM via `execute_block`
  (`bin/dwowd/src/block_acceptor.rs:621-636`); the metadata tables it accumulates
  are what L2 proof verification checks.

### Verification Flow

```
Block tx witness → decode_and_reconcile → verify_core_tx_with_tables
  → load_zkbin (contracts sled tree) → verify_zkp + tx_binding
```

1. **Block inclusion**: dwowd validates all ZK proofs before adding transactions to blocks
2. **Witness**: Proofs and the core transaction travel in the transaction witness, not in an embedded `zkbin_data` field
3. **Verification scope**: `verify_zkp` is a pure function of proof, zkbin bytes and public inputs; full block acceptance is not stateless because it executes contract WASM (`execute_block`) to produce the metadata tables
4. **Trust model**: Wallet scanner trusts dwowd's validation; only performs note decryption

## WASM Runtime Architecture

### Single Backend Trait

The runtime uses one `RuntimeBackend` trait (`src/runtime/vm_runtime.rs:67-97`) and
`BackendPtr = Arc<dyn RuntimeBackend>`, replacing the earlier three-trait design.
`TxBackend` implements `RuntimeBackend` (`src/linear/src/execution.rs:1124`). Its
methods cover contract lookup/init/bincode, state DB insert/get/remove/contains_key,
blockchain queries, and block-anchor append. None of `ContractStoreAccess`,
`SimpleDbAccess`, `BlockchainAccess`, or `linear_wasm_adapter.rs` exists in the
tree.

### Runtime Creation

```rust
pub fn new(
    wasm_bytes: &[u8],
    backend: BackendPtr,
    contract_id: ContractId,
    verifying_block_height: BlockHeight,
    block_target: BlockTarget,
    tx_hash: TransactionHash,
    tx_commitment: [u8; 32],
    call_idx: u8,
) -> Result<Self>
```

`execute_block` constructs a `TxBackend` per call wrapping the shared canonical
overlay (or an uncle's independent clone) plus the store, height, RandomX VM and
`block_anchor_tree` handles, and passes it as `BackendPtr`.

## ZK Verification Integration

There is no `ZkVerifier` struct. `verify_zkp(proof, zkbin_bytes, instances)` is a
free function called by `verify_core_tx_with_tables`; mempool admission uses
`verify_single_tx` for witness decoding/reconciliation and proof-presence checks.
`CChainState` has no `contract_store`, `state_db`, or `zk_verifier` fields; its
actual fields include `store`, `supply_chain`, `consensus`, `finality_config`,
`fee_window`, and `contract_risk_tracker`, plus the caches and trees declared in
`src/linear/src/chain_state.rs:140-221`.

## Verification vs Execution

| Aspect | Verification | Execution (WASM Runtime) |
|--------|--------------|--------------------------|
| **Purpose** | Verify ZK proofs in blocks | Execute contract logic |
| **Trigger** | Block sync, transaction validation | Contract calls in blocks |
| **WASM** | Used during block acceptance (`execute_block` supplies metadata tables); `verify_zkp` itself is pure | `Runtime::new()` with wasmer |
| **State** | Read-only zkbin loaded from the contracts sled tree (`load_zkbin`) | Read/write via `RuntimeBackend` (`TxBackend`) |
| **Location** | `zk_verifier.rs` | `execution.rs` / `vm_runtime.rs` |

## Key Files

| File | Purpose |
|------|---------|
| `src/linear/src/execution.rs` | `execute_block` (WASM re-execution), `genesis_contracts` (9 deployments), `apply_genesis_deployments` |
| `src/linear/src/zk_verifier.rs` | `verify_core_tx_with_tables`, `verify_single_tx`, `load_zkbin`, `decode_and_reconcile` |
| `bin/dwowd/src/block_acceptor.rs` | Block acceptance pipeline with ZK verification |
| `src/runtime/vm_runtime.rs` | `Runtime::new()`, `RuntimeBackend`, WASM execution |

## Design Trade-offs

### Linear's Verification Model
- **Pros**: `verify_zkp` is stateless given zkbin bytes and public inputs; proof verification logic is local
- **Cons**: Full block acceptance is not stateless — it runs `execute_block` WASM to obtain metadata tables and execute state transitions

The witness carries the prover's proofs and core transaction; the zkbin binaries are read from the contracts sled tree, not embedded in blocks. Public inputs come from contract metadata accumulated during `execute_block`, not from a `zkbin_data` block field.

## Related Documentation

- [ZK Verification](../zk/zk_verification.md) - Pure stateless proof verification
- [Linear Blockchain](./linear_blockchain.md) - Linear chain architecture overview
- [Wallet Architecture](../wallet.md) - Scanner trust model
- [Sync Protocol](../sync-protocol.md) - Block synchronization with verification