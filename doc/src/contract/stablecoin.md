# DarkWow Stablecoin Architecture

> **Contract specification.** For developer integration details, see [Stablecoin Dev Guide](../dev/contracts/stablecoin.md).

*Privacy-preserving collateralized stablecoin with configurable models and multi-collateral support.*

## Status: the custody-dependent arms are disabled (2026-10-25)

`OpenPositionV1` (`0x01`), `AddCollateralV1` (`0x02`), `MintStableV1` (`0x04`), `LiquidateV1`
(`0x06`) and `RedeemStableV1` (`0x0A`) are **refused** with `CustodyModelUnavailable` before any
state read. The contract does not custody collateral: a deposit is a `promissory_note::transfer_v1`
whose value commitment the parent can check, but whose **recipient it cannot** — the wire `Output`
carries only commitments and an encrypted note — so a depositor can keep the note and mint against
`total_collateral` bookkeeping. Minting and liquidation consume that unbacked ledger, and
redemption released it without paying the redeemer. Paying and verifying it needs a custody
primitive that exposes a parent-checkable recipient and amount; the genesis `Purse` keeps amounts
off-wire. The market is inert until that primitive exists. Design records: `OBL-C272` in
[`decisions.md`](../arch/decisions.md); register rows `OBL-C92` and `OBL-C273` close on the
refusal.

## Token Movement

Stablecoin uses [PromissoryNote](promissory_note.md) `TransferV1` (0x04) child calls
for all token movement. Debt, collateral, and accumulated fees are tracked via direct
DB key writes (`CDP_TOTAL_DEBT_KEY`, `CDP_TOTAL_COLLATERAL_KEY`, `CDP_ACCUMULATED_FEES_KEY`).
Collateralization ratio checks and governance reports read these DB keys directly.

## Overview

The DarkWow stablecoin is a privacy-preserving collateralized stablecoin that supports:

- **Multi-collateral**: XMR, DRKW, and ETH (via bridge) as collateral (design-only; see §Multi-Collateral Support)
- **Configurable models**: PooledDebt, Liquity, Fractional, or IndividualCDP
- **Hot/Cold separation**: Cheap user operations, precise governance
- **Dead man switch**: Emergency shutdown if executive authority unresponsive (not implemented; see §Dead Man Switch)
- **ZK privacy for positions**: individual positions, their amounts and their holders are commitments — hidden. The *aggregate* figures are not: a governance report carries `total_collateral`, `total_debt`, `total_redeemed` and `outstanding` as plaintext `u64`s in its call data, which is public, because the host has to compare them against the config DB before the report means anything. "All amounts hidden" was never true of that path; the individual positions it is true of are a different thing from the totals the contract tracks for its solvency rule.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                     Stablecoin Contract                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐       │
│  │   Collateral │    │   Debt Pool  │    │    PI        │       │
│  │    Pools    │◄──▶│  (global)   │◄──▶│  Controller │       │
│  └──────────────┘    └──────────────┘    └──────────────┘       │
│                                                                   │
│  Collateral Types: XMR, DRKW, ETH                                  │
│  Models: PooledDebt | Liquity | Fractional | IndividualCDP        │
│                                                                   │
└─────────────────────────────────────────────────────────────────┘
```

## Configurable Models

**One model is implemented, and the field that would select another is not read.**
*Corrected 2026-10-11 (`F-516`).* This section said "The stablecoin deployer selects
the model at initialization" and tabulated four. Measured: `InitializeParams` carries
a `model: StablecoinModel` field, and `init_contract` **decodes it and never stores
it** — it writes the version, the PI state, the ratios, the contract ids and the
governance key, and `params.model` reaches no tree and no branch. Every engine path
is the pooled one.

| Model | Min Collateral | Liquidation | Governance | Implemented |
|-------|---------------|-------------|------------|-------------|
| **PooledDebt** | 150% | Global pool | PI Controller | **yes** |
| **Liquity** | 110% | Stability pool | None | no |
| **Fractional** | 80% | Mixed | Partial algorithmic | no |
| **IndividualCDP** | 150% | Per-position | Per-asset | no |

A deployment naming `Liquity` therefore gets pooled-debt behaviour, and cannot tell
from the result: the parameter is accepted, encoded, decoded and dropped. The
columns above describe the models as *intended*; only the first row is what the
contract does. Recorded as `OBL-C231`.

## Contract Functions

| Function | Opcode | Description |
|----------|--------|-------------|
| `InitializeV1` | `0x00` | Initialize stablecoin with model and parameters |
| `OpenPositionV1` | `0x01` | **Refused** (`CustodyModelUnavailable`): the deposit recipient is not parent-checkable |
| `AddCollateralV1` | `0x02` | **Refused** (`CustodyModelUnavailable`): same custody gap |
| `RemoveCollateralV1` | `0x03` | Remove collateral (subject to ratio check) |
| `MintStableV1` | `0x04` | **Refused** (`CustodyModelUnavailable`): the collateral ledger is unbacked |
| `RepayStableV1` | `0x05` | Repay stablecoin debt |
| `LiquidateV1` | `0x06` | **Refused** (`CustodyModelUnavailable`): there is no custodied collateral to seize |
| `UpdateConfigV1` | `0x07` | Update configuration parameters |
| `GovernanceReportV1` | `0x08` | Precise collateral/outstanding ratio — verifies on-chain state, enforces no fractional reserve (quotient-remainder, cold) |
| `AccrueInterestV1` | `0x09` | Precise interest accrual (quotient-remainder, cold) |
| `RedeemStableV1` | `0x0A` | **Refused** (`CustodyModelUnavailable`): the pool does not custody collateral; see Status above |
| `SpendHookCallback` | `0x0B` | Process spend_hook callback from PN burn (internal) |

## Promissory Note Lifecycle Integration

The stablecoin is the **sole issuer** in the Promissory Note ecosystem. It creates and destroys tokens through the PN contract, making it the gateway for stablecoin supply management.

### Role in the PN Lifecycle

| Phase | PN Opcode | Stablecoin Operation | Status |
|-------|-----------|---------------------|--------|
| **Mint** | TransferV1 (0x04) | `MintStableV1` — **refused** (custody model unavailable) | Disabled |
| **Transfer** | TransferV1 (0x04) | `RemoveCollateralV1` and `RepayStableV1` remain reachable (each requires a `TransferV1` child); `OpenPositionV1`, `AddCollateralV1`, `MintStableV1` and `LiquidateV1` are **refused** (`CustodyModelUnavailable`) | Partly implemented |
| **Burn** | RevokeV1 (0x03) | `PN::RevokeV1` — direct burn with spend_hook callback | Implemented |
| **Redeem** | RedeemV1 (0x01) | `RedeemStableV1` — **refused**; the pool does not custody collateral | Disabled |

### Architecture Note: PN Lifecycle Usage

MintStableV1 and RepayStableV1 use TransferV1 (0x04) — stablecoins are pre-minted
to the contract during initialization and transferred out/in. However, the full PN
lifecycle is increasingly used:

- **RedeemV1 (0x01)**: `RedeemStableV1` is **refused** (`CustodyModelUnavailable`). It used to
  call PN::RedeemV1 and decrement `total_collateral` while no child paid the redeemer; see Status
  above.
- **RevokeV1 (0x03)**: Direct burns via PN::RevokeV1 with `spend_hook = stablecoin_cid`
  trigger the `__spend_hook` callback. The callback records nullifiers and
  increments `total_redeemed` in the same overlay for atomicity.
- **RegisterTypeV1 (0x00) / IssueV1 (0x02)**: Not yet used directly; minting remains
  via TransferV1.

### spend_hook Callback Architecture

The stablecoin uses `define_contract_with_spend_hook!` to export a `__spend_hook`
WASM function alongside the standard 4 exports. When a user burns stablecoins via
`PromissoryNote::RevokeV1` with `spend_hook = stablecoin_contract_id`, the PN
contract dispatches a callback to the stablecoin:

```
User calls PN::RevokeV1 (spend_hook = stablecoin_cid)
  → PN verifies nullifiers, builds BurnSpendHookPayload
  → PN calls emit_spend_hook(stablecoin_cid, payload)
    → Host writes to Env.spend_hook_request
      → Blockchain pipeline loads stablecoin WASM
        → stablecoin.__spend_hook(payload)
          → process_spend_hook():
              1. Deserializes BurnSpendHookPayload
              2. Verifies caller_contract_id == expected PN contract
              3. Checks nullifiers for replay (DB lookup)
              4. Builds SpendHookCallbackUpdateV1
              5. Returns update via set_return_data
        → stablecoin.apply(update_data)
          → apply_spend_hook_callback():
              1. Records nullifiers in nullifier tree (replay protection)
              2. Increments total_redeemed counter in config DB
              3. Enables computation: Outstanding = Minted - Redeemed
```

**Atomicity**: The callback runs in the same overlay as the parent burn. If
verification fails or the nullifier is a duplicate, the entire overlay is
reverted — the burn does not take effect.

**SpendHookCallback (0x0B)**: An internal opcode that can only be reached via
`__spend_hook`, never via `exec()`. Calling it through `process_instruction`
returns an error. This separation prevents reentrancy: the callback goes through
`__spend_hook`, not the contract's main `__entrypoint`.

**Nullifier tracking**: Processed nullifiers are stored in the callback nullifier
tree, enabling the contract to compute redemption totals and detect replay
attempts.

### Balance Sheet Tracking

The contract tracks:

| Key | Purpose |
|-----|---------|
| `CDP_TOTAL_DEBT` | Total stablecoins minted (outstanding debt) |
| `CDP_TOTAL_COLLATERAL` | Total collateral locked |
| `CDP_ACCUMULATED_FEES` | Interest/fees accrued |
| `CDP_TOTAL_REDEEMED` | Total redeemed via RedeemStableV1 + spend_hook callbacks |
| `SPEND_HOOK_NULLIFIERS` | Processed spend_hook callback nullifiers (replay protection) |
| `GOVERNANCE_REPORTS` | Historical governance reports for public audit |

`CDP_TOTAL_REDEEMED` is incremented by both `RedeemStableV1` (when stablecoins
are redeemed for collateral via PN::RedeemV1) and `apply_spend_hook_callback`
(when stablecoins are burned via PN::RevokeV1 with spend_hook). Outstanding
circulation is computed as `Outstanding = CDP_TOTAL_DEBT - CDP_TOTAL_REDEEMED`.

### Governance Report: No Fractional Reserve Proof

`GovernanceReportV1 (0x08)` provides cryptographically-enforced proof of full
collateralization:

1. **On-chain verification**: Reads `total_debt`, `total_collateral`, and
   `total_redeemed` from the config DB. Rejects the report if the reporter's
   params don't match on-chain state.
2. **Outstanding computation**: `outstanding = total_debt - total_redeemed`
3. **No fractional reserve**: Enforces `total_collateral >= outstanding`. Returns
   `InsufficientCollateral` if violated.
4. **Persistence**: The verified report is stored in the `governance_reports`
   tree keyed by `poseidon_hash(asset_id, outstanding, total_collateral, ratio)`,
   providing an on-chain audit trail.

The ZK circuit (`governance_report.zk`) computes, as an integer quotient,

    collateral_ratio_bps = floor(total_collateral * 10000 / outstanding)

over `outstanding = total_debt - total_redeemed` — the live liability, and the denominator the
entrypoint uses for the no-fractional-reserving rule above. It exposed `total_collateral`,
`total_debt`, `outstanding`, the ratio, the interest and the tx pair as public inputs; the
entrypoint verifies every one of them against on-chain state before accepting the proof, and the
ratio is the one it cannot recompute, which is why the proof pins it to the exposed amounts.

This paragraph said `base_div(total_collateral, outstanding)`: the divider was right and the opcode
was wrong. `base_div` computes `a·b^(p−2)` — a number near *p*, not a ratio — and it has not been
used here since the RC4 pass replaced it.

### Cross-Contract Validation

All child calls to PN use `validate_child_contract_id` to prevent routing attacks
and `validate_child_value_commit` to verify transfer amounts. `RedeemStableV1` is refused before
any child validation (see Status above).

## ZK Circuits

All **10** circuits compiled to `.zk.bin`:

| Circuit | Purpose |
|---------|---------|
| `init.zk` | Prove initialization parameters |
| `open_position.zk` | Prove CDP position creation |
| `add_collateral.zk` | Prove collateral addition |
| `remove_collateral.zk` | Prove collateral removal with ratio check |
| `mint_stable.zk` | Prove stablecoin minting within limits |
| `repay_stable.zk` | Prove debt repayment |
| `liquidate.zk` | Prove liquidation conditions met |
| `governance_report.zk` | Prove precise ratio report (quotient-remainder) |
| `accrue_interest.zk` | Prove precise interest calculation (quotient-remainder) |
| `update_config.zk` | Prove a configuration update is authorized (missing from this table and from its count until 2026-10-12 — `F-005`) |

## Multi-Collateral Support

Not implemented in the pooled-debt code: `InitializeParams.collateral_params` is decoded but never stored or read, and no handler uses per-asset parameters. Risk checks use only the global config values (`min_collateralization_ratio`, `liquidation_threshold`), whose fallback constants are `CDP_MIN_COLLATERALIZATION_RATIO` = 15000 and `CDP_LIQUIDATION_THRESHOLD` = 13000; `MAX_DEBT_SHARE_PER_COLLATERAL` (5000) and `ETH_HAIRCUT`/`XMR_HAIRCUT`/`DRK_HAIRCUT` are defined in `lib.rs` but unused. The ETH/XMR/DRKW table is design-only.

## Hot/Cold Circuit Separation

Operations are split by computational cost:

### Hot (Cheap, Frequent)

| Operation | Method | Cost |
|-----------|--------|------|
| Deposit | LTE + cross-mul | ~100 constraints |
| Mint | LTE + cross-mul | ~100 constraints |
| Withdraw | LTE + cross-mul | ~100 constraints |
| Repay | LTE + cross-mul | ~100 constraints |

### Cold (Expensive, Rare)

| Operation | Method | Cost |
|-----------|--------|------|
| `GovernanceReportV1` | quotient-remainder | ~1 mul + 2 comparisons, plus a `range_check(64)` per operand |
| `AccrueInterestV1` | quotient-remainder | same |

Neither uses `BaseDiv` any more, and the "~500 field muls" these rows carried was in any case an
estimate of the wrong opcode: the RC4 pass replaced `base_div` with the quotient-remainder pattern
(`q·d ≤ n < (q+1)·d`), which is far cheaper and — unlike field division — yields the *integer*
quotient the governance ratios are defined by. `base_div` computes `a·b^(p−2)`, a number near `p`,
which is not a ratio at all.

Cold operations are for monthly governance reporting and precise interest calculations. Hot operations handle user actions.

## Dead Man Switch

Not implemented. `InitializeParams.dead_man_switch` is decoded but never stored or read, and no endpoint performs `LiquidateAll`, `DisableMinting`, or `EnableFreeWithdrawals`. The fallback init sets `timeout_blocks` to 0, and `DEAD_MAN_DEFAULT_TIMEOUT`/`DEAD_MAN_DEFAULT_ENABLED` are unused constants.

## Price Feed

AMM-based TWAP price discovery (P2P Oracle):

```
External Pool → TWAP → PI Controller → Redemption Rate
```

No centralized oracles - the AMM pool itself provides price discovery.

## Opcode Status

| Opcode | Status | Use |
|--------|--------|-----|
| `LessThanOrEqual` (0x55) | ✅ Verified Sound | Collateralization checks |
| `BaseDiv` (0x58) | ✅ Implemented | Field division `a·b^(p−2)`; the ratio and interest circuits use the quotient-remainder instead, which is what yields an *integer* ratio |
| `less_than_strict` | ✅ Sound | Bounded comparisons |

## Relationship to Bridge

The bridge provides multi-collateral support:

| Chain | Token | Integration |
|-------|-------|-------------|
| Ethereum | ETH | Native via bridge |
| Monero | XMR | Privacy-native |
| Zcash | ZEC | Shielded |
| Litecoin | LTC | Trade pair |

## Governance: Compositional Concern

**Governance integration is a compositional concern for deployers**, not the contract itself. The contract provides financial primitives; governance organization is your responsibility.

### Pre-Deployment Checklist

1. **DAO should pre-exist deployment**
   - Create DAO and operational BEFORE stablecoin deployment
   - Define governance token and initial supply
   - Set up voting mechanisms

2. **Deployment wallet = DAO multisig**
   - Deployer wallet should be a DAO multisig, not an individual
   - Dead man switch is not implemented; primary governance is the DAO
   - All executive actions via DAO voting

3. **Initial parameters via governance**
   - Minimum collateralization ratio
   - Liquidation thresholds
   - PI controller settings
   - Dead man switch configuration (not implemented)

### Staking Integration (External)

Staking tokens to the stablecoin for governance weight is configured at the **DAO level**, not the contract level. The contract provides financial primitives; how staking integrates with your DAO's governance is your design decision.

### DrainProtection (Optional)

- **Dead man switch is not implemented** (`InitializeParams.dead_man_switch` is decoded but never stored or read)
- Deployers can add [DrainProtection](./drain_protection.md) as an additional layer
- 8 best practices available but not required
- Your governance structure determines which practices make sense

### Summary: Where Decisions Are Made

| Concern | Where Decided |
|---------|----------------|
| Collateral types | Contract deployment |
| Model selection | Contract deployment |
| Interest rates | DAO governance |
| Emergency shutdown | Dead man switch (not implemented) + DAO |
| Staking for governance | DAO organization |
| Executive actions | DAO multisig |

## See Also
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis


- [Stablecoin Contract](../../../src/contract/stablecoin/)
- [Bridge](./bridge.md)
- [Opcodes](../arch/zk/opcodes.md)
- [DrainProtection](./drain_protection.md)
