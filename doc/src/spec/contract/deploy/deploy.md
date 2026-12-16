# Deployooor

## Abstract

This contract enables deployment of custom smart contracts on chain.
A user deploys their custom `WASM` bincode via `DeployV1`, and can then `LockV1`
the contract so its code is final and can't be modified further.

There is **no separate update selector**: `Deployooor` exposes exactly `DeployV1` (0x00) and
`LockV1` (0x01). `DeployUpdateV1` is `DeployV1`'s state update and is dispatched by
`entrypoint.rs::process_update` to `deploy_process_update_v1` (which writes
`lock[contract_id] = false`). Because `DeployV1` derives the `ContractId` from
`DeployParamsV1::public_key`, re-deploying with the same key replaces the WASM and
re-runs `__initialize` under the same `ContractId` while it is unlocked; `LockV1`
is what makes the contract immutable.

**Note**: The `dwow_wallet` wallet integrates with Deployooor via `apply_tx_deploy_data()` for scanning deployments and `deploy_contract()` for creating new deployments. Contract deployment requires fee payment infrastructure (NativeToken::FeeV3 integration).

- [Concepts](concepts.md)
- [Scheme](scheme.md)

