# Scheme

Let $ℙₚ$ be defined as in the section [Pallas and Vesta](../../crypto-schemes.md#pallas-and-vesta).

## Deploy

This function initializes a smart contract deployment.

* Wallet builder: `src/contract/deployooor/src/client/deploy_v1.rs`
* WASM VM code: `src/contract/deployooor/src/entrypoint/deploy_v1.rs`

### Function Params

Define the deploy params
$$ \begin{aligned}
  \t{Params}_\t{Deploy}.WASM &∈ \t𝔹^* \\
  \t{Params}_\t{Deploy}.PK &∈ ℙₚ \\
  \t{Params}_\t{Deploy}.IX &∈ 𝔹^* \\
\end{aligned} $$

`IX` is the new contract's `__initialize` payload, passed through verbatim.

```rust
{{#include ../../../../../src/sdk/src/deploy.rs:deploy-deploy-params}}
```

### Contract Statement

**Contract deployment status** &emsp; the contract is not locked. If locked then fail.

**WASM bincode validity and required exports** &emsp; `wasmparser::validate` accepts the WASM, and the module exports `memory`, `__initialize`, `__entrypoint`, `__update` and `__metadata`. If any check fails then fail.

### Signatures

There should be a single signature attached, which uses $\t{PK}$ as the
signature public key.

## Lock

This function finalizes the smart contract state definition.

* Wallet builder: `src/contract/deployooor/src/client/lock_v1.rs`
* WASM VM code: `src/contract/deployooor/src/entrypoint/lock_v1.rs`

### Function Params

Define the lock params
$$ \begin{aligned}
  \t{Params}_\t{Lock}.PK &∈ \tℙₚ \\
\end{aligned} $$

```rust
{{#include ../../../../../src/contract/deployooor/src/model.rs:deploy-lock-params}}
```

### Contract Statement

**Contract deployment status** &emsp; whether the contract exists (`DeployError::ContractNonExistent`) and whether it is already locked (`DeployError::ContractLocked`). If it does not exist or is already locked then fail.

### Signatures

There should be a single signature attached, which uses $\t{PK}$ as the
signature public key.
