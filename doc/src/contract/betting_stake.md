# Betting Stake Contract

A composable contract that allows capital providers to stake against betting contracts (Dice, Baccarat, Lottery) in exchange for a share of the house edge over time.

## Composition

**Not implemented as described.** The crate defines `BETTING_STAKE_PURSE_CONTRACT_ID` but
never writes it to the info tree or uses it; `init_contract` seeds only the promissory-note
contract id, and no entrypoint calls Purse. `StakeV1` and `UnstakeV1` each
require exactly **one** child, `promissory_note::transfer_v1 (0x04)` — the value moves as a
promissory-note transfer, not as a Purse deposit or withdrawal.

The composition the contract is being built toward: the table pool stake, per-staker
positions, and earnings/losses pools tracked in Purses, with Stake calling
`Purse::DepositV1`, Unstake calling `Purse::WithdrawV1`, and earnings distribution using
Purse proportional transfers, so the Purse handles balance integrity via Pedersen
commitments.

## Purpose

Betting games (Dice, Baccarat, Lottery) require capital to pay out winners. The house edge provides positive expected value, but capital constraints limit bet sizes and growth.

The Betting Stake contract enables:
- **Capital aggregation**: Multiple stakers pool capital
- **Risk sharing**: Losses distributed proportionally
- **Yield generation**: Stakers earn house edge over time

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Betting Stake Layer                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐      │
│  │  Table       │    │  Stake       │    │  Earnings    │      │
│  │  Registry     │◄──►│  Positions   │◄──►│  Tracker     │      │
│  │              │    │              │    │              │      │
│  │ - total_stake│    │ - stake_id  │    │ - accum_earnings
│  │ - losses     │    │ - amount    │    │ - accum_losses│     │
│  │ - earnings   │    │ - earnings  │    │              │      │
│  └──────────────┘    └──────────────┘    └──────────────┘      │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
           │                    │                    │
           ▼                    ▼                    ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Betting Contracts                           │
├──────────────┬──────────────┬──────────────┬────────────────────┤
│    Dice      │   Baccarat   │   Lottery    │   (extensible)     │
│              │              │              │                    │
│ House edge:  │ House edge:  │ House edge:  │                    │
│ ~2%          │ ~1.5%        │ 10-30%       │                    │
└──────────────┴──────────────┴──────────────┴────────────────────┘
```

## Data Model

### TableStakeRegistry

Tracks aggregate staking for each betting table:

```rust
struct TableStakeRegistry {
    version: u8,                   // record version — the first byte of every record
    betting_contract_id: pallas::Base,
    total_stake: u64,              // Total capital staked
    accumulated_earnings: u64,     // Earnings to distribute
    accumulated_losses: u64,       // Losses to absorb
    staker_count: u64,
    house_edge_bp: u32,            // Basis points
    risk_profile: u8,             // 0=Low, 1=Medium, 2=High
}
```

The `version` field was missing from this snippet and from `Stake` below until 2026-10-12. It is
the first byte of every stored record, so a reader reconstructing the layout from these snippets
reads every later field at the wrong offset. `Stake` also carries an `instance_seed`.

### Stake

Individual staker position:

```rust
struct Stake {
    version: u8,                   // record version — the first byte of every record
    instance_seed: [u8; 32],       // per-capability key derivation seed
    stake_id: pallas::Base,
    table_id: pallas::Base,
    staker_pub: PublicKey,
    original_amount: u64,
    current_amount: u64,           // Reset to 0 on unstake; losses accrue in table.accumulated_losses
    accumulated_earnings: u64,
    created_at: u64,
    unstake_requested_at: Option<u64>,
    is_active: bool,
}
```

## Contract Functions

| Opcode | Function | Description |
|--------|----------|-------------|
| 0x00 | InitializeV1 | Initialize staking for a betting table |
| 0x01 | StakeV1 | Stake capital against a table |
| 0x02 | UnstakeV1 | Withdraw stake + earnings |
| 0x03 | ClaimEarningsV1 | Claim accumulated earnings |
| 0x04 | UpdateRiskV1 | Update after bet settlement |

## Economic Model

### Staker Returns

Staker expected value over N bets:

```
E[return] = N × avg_bet × house_edge × staker_share
           - N × avg_bet × loss_absorption_ratio × loss_probability
```

As N → ∞, variance → 0, and return → positive (house edge - risk premium).

### Risk Profile Premiums

Different games have different risk profiles:

| Profile | Games | Risk Premium | Rationale |
|---------|-------|--------------|----------|
| Low | Dice | ~100bp | Small variance, frequent bets |
| Medium | Baccarat | ~250bp | Moderate variance |
| High | Lottery | ~500bp | Large jackpot variance |

### Loss Absorption

Losses are aggregated on the table rather than updated per stake. `UpdateRiskV1` computes
a table-level loss and accumulates it in `TableStakeRegistry`; an individual staker's share is
applied at withdrawal time from the table's accumulators:

```
stake_share_bp = stake.current_amount × 10000 / table.total_stake
staker_loss_i  = table.accumulated_losses × stake_share_bp / 10000
```

If total losses exceed total stake, stakers are wiped out (no clawback from contract).

## Integration with Betting Contracts

Betting contracts call `UpdateRiskV1` after settlement:

```
1. Bet settles (player wins or loses)
2. If player wins:
   - payout_amount = winnings
   - house_share = caller-supplied params.house_share
   - staker_loss = payout_amount - params.house_share   (saturating_sub)
   - house_edge_earnings = payout_amount × table.house_edge_bp / 10000
3. Staking contract updates:
   - table.accumulated_earnings += house_edge_earnings
   - table.accumulated_losses += staker_loss
   - table.total_stake -= staker_loss                   (saturating_sub)
```

`UpdateRiskV1` does not compute `house_share = payout × (1 - house_edge)`; the caller supplies
`params.house_share`, and earnings are computed from the table's `house_edge_bp`.

## Capital Efficiency

Compared to traditional insurance:

| Metric | Insurance | Betting Stake |
|--------|----------|---------------|
| Capital efficiency | ~10x leverage | ~100x leverage |
| Claims frequency | Discrete | Continuous |
| Risk granularity | Categorical | Continuous |
| Settlement time | Days | Blocks |

## Use Cases

### 1. Dice Table Capital

- Staker deposits $10,000
- Table averages 1000 bets/day at $100 avg
- Daily house edge ≈ $2,000 (2%)
- Staker daily earnings ≈ $1,900 (after 5% risk premium)
- Monthly yield ≈ 5.7%

### 2. Baccarat Liquidity

- Multiple stakers pool $100,000
- Table offers Banker/Player/Tie bets
- Risk-adjusted yield ~4% monthly
- Large wins absorbed proportionally

### 3. Lottery Underwriting

- Lottery house edge 20%
- Jackpot variance high
- Stakers earn premium for jackpot risk
- Positive expected value over many draws

## Comparison with Insurance Market

The [Insurance Market](./insurance_market.md) contract handles categorical risks (smart contract hacks, oracle failures), while Betting Stake handles continuous financial risk from betting games.

Both can use prediction markets for risk pricing.

## Promissory Note Lifecycle Integration

The Betting Stake contract is a **token mover** in the Promissory Note ecosystem — it
pools staker capital and distributes earnings via TransferV1.

### Why Betting Stake Uses TransferV1

All Betting Stake PN child calls use **TransferV1 (0x04)** exclusively:

| Operation | PN Child Call | What Actually Happens |
|-----------|--------------|----------------------|
| StakeV1 | TransferV1 | Staker transfers capital to the stake pool |
| UnstakeV1 | TransferV1 | Contract returns stake + earnings to staker |
| ClaimEarningsV1 | TransferV1 | Contract pays accumulated earnings to staker |

This is architecturally correct: Betting Stake manages existing tokens on behalf of
stakers. It does not mint or burn — tokens are promissory-note commitments moved by PN transfers;
the stablecoin's mint/redeem arms are currently refused ([stablecoin](stablecoin.md) §Status).

### Custody Model

The Betting Stake contract pools capital from multiple stakers. Each staker's position
is tracked individually. Losses are distributed proportionally when bets pay out.
Stakers can withdraw their remaining stake + earnings at any time via UnstakeV1 or
ClaimEarningsV1.

### Cross-Contract Validation

Child calls validate both `contract_id` and `value_commit` to prevent routing attacks
and ensure the correct stake or payout amount is transferred.

## Security Considerations

1. **Sufficient capital**: Stakers must maintain stake > expected losses
2. **Correlation risk**: Multiple large payouts could exceed total stake
3. **Front-running**: Unstake timing could affect loss distribution
4. **Oracle risk**: Payout amounts must be verified

## Extension Points

1. **Tiered staking**: Different risk tiers for different staker appetites
2. **Leverage**: Enables amplified returns (and losses)
3. **Cross-table pooling**: Combine risk across multiple games
4. **Prediction market integration**: Dynamic risk pricing

## See Also

- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis
