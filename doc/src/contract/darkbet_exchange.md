# DarkBet Exchange Architecture

A unified decentralized betting exchange supporting two modes:
- **Order-Book Mode**: Peer-to-peer back/lay matching
- **AMM Pool Mode**: Constant-product automated market making

## Overview

DarkBet Exchange composes only with `promissory_note::TransferV1` (0x04) children. Order-book
matching and AMM liquidity provision are implemented in the contract itself; market resolution
checks `oracle_pub.x` against `market.oracle_id` and makes no Oracle, Attestation, BettingStake
or DAO-Escrow child call.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         DarkBet Exchange Architecture                         │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │                           MARKET CREATION                               │  │
│  │                                                                        │  │
│  │   CreateMarketV1(market_type=0) ──► Order-Book Mode                   │  │
│  │   CreateMarketV1(market_type=1) ──► AMM Pool Mode                     │  │
│  │                                                                        │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
│                               │                                              │
│          ┌───────────────────┴───────────────────┐                          │
│          ▼                                       ▼                          │
│  ┌─────────────────────┐             ┌─────────────────────┐              │
│  │    ORDER-BOOK        │             │      AMM POOL       │              │
│  │                      │             │                      │              │
│  │ PlaceBackV1 (0x01)  │             │ BuyPositionV1 (0x07) │              │
│  │ PlaceLayV1 (0x02)   │             │ AddLiquidityV1 (0x08)│              │
│  │ MatchOrdersV1 (0x03)│             │ RemoveLiquidity(0x09)│              │
│  │ CancelOrderV1 (0x06)│             │ ClaimWinningsV1(0x0A)│              │
│  │                      │             │                      │              │
│  │ Back/Lay orders      │             │ Positions:           │              │
│  │ matched peer-to-peer │             │ Outcome shares priced │              │
│  │                      │             │ by AMM formula       │              │
│  └─────────────────────┘             └─────────────────────┘              │
│          │                                       │                            │
│          └───────────────────┬───────────────────┘                            │
│                              ▼                                                │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │                      COMMON OPERATIONS                                  │  │
│  │                                                                        │  │
│  │   ResolveMarketV1 (0x04) ──► Oracle outcome supplied (oracle_pub/id check) │  │
│  │   SettleMarketV1 (0x05)  ──► Winners paid from pool                   │  │
│  │                                                                        │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Market Types

### Order-Book Mode (market_type = 0)

Peer-to-peer betting via DEX-style order matching:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    Order-Book Mode Flow                                    │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  1. House creates market with CreateMarketV1(market_type=0)            │
│                                                                          │
│  2. Alice places BACK order:                                            │
│     "Team A Wins @ 2.5" with 100 stake                                 │
│                                                                          │
│  3. Bob places LAY order:                                               │
│     "Team A Wins @ 2.4" with 104 liability                             │
│                                                                          │
│  4. Matcher matches orders at 2.4 (lay's worse odds)                  │
│     → Spread (0.1) incentivizes LP                                     │
│                                                                          │
│  5. Oracle resolves: Team A Wins                                       │
│                                                                          │
│  6. Settlement:                                                         │
│     → Alice wins: 100 × 2.4 = 240 (minus commission)                   │
│     → Bob loses: Forfeits liability (144) to Alice                    │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

### AMM Pool Mode (market_type = 1)

Automated market making via constant-product formula:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    AMM Pool Mode Flow                                    │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  1. House creates AMM pool with CreateMarketV1(market_type=1)         │
│                                                                          │
│  2. LPs add liquidity:                                                  │
│     → Receive LP shares representing pool ownership                     │
│     → No fee accrual is implemented: LpShare.earned_fees stays 0,      │
│       RemoveLiquidityV1 withdraws 0 fees, and Market::calculate_payout  │
│       is never called                                                   │
│                                                                          │
│  3. Alice buys 100 YES shares:                                         │
│     price = (other_pools × amount) / (pool_for_outcome + amount)       │
│           = (1000 × 100) / (1000 + 100) = 90 tokens (integer division) │
│     YES pool increases by params.amount: 1000 + 100 = 1100             │
│                                                                          │
│  4. Bob buys 100 NO shares:                                            │
│     price = (1100 × 100) / (1000 + 100) = 100 tokens                  │
│     NO pool increases by params.amount: 1000 + 100 = 1100              │
│                                                                          │
│  5. Oracle resolves: YES wins                                          │
│                                                                          │
│  6. Claim: Alice claims payout, Bob's tokens redistributed             │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

## Contract Functions

| Opcode | Function | Mode | Description |
|--------|----------|------|-------------|
| 0x00 | CreateMarketV1 | Both | Create market (order-book or AMM) |
| 0x01 | PlaceBackV1 | Order-Book | Place back order |
| 0x02 | PlaceLayV1 | Order-Book | Place lay order |
| 0x03 | MatchOrdersV1 | Order-Book | Match back and lay |
| 0x04 | ResolveMarketV1 | Both | Oracle resolves outcome |
| 0x05 | SettleMarketV1 | Both | Distribute winnings |
| 0x06 | CancelOrderV1 | Order-Book | Cancel unmatched order |
| 0x07 | BuyPositionV1 | AMM | Buy outcome position |
| 0x08 | AddLiquidityV1 | AMM | Add LP liquidity |
| 0x09 | RemoveLiquidityV1 | AMM | Remove liquidity |
| 0x0A | ClaimWinningsV1 | AMM | Claim position winnings |

## Data Model

### Market

```rust
pub struct Market {
    pub version: u8,
    pub market_id: pallas::Base,
    pub creator: PublicKey,
    pub description: String,
    pub outcomes: Vec<String>,
    pub oracle_id: pallas::Base,
    pub commission_bp: u32,
    pub market_type: MarketType,  // NEW: OrderBook or AmmPool
    pub state: MarketState,
    // Order-book fields
    pub back_volume: u64,
    pub lay_volume: u64,
    pub matched_volume: u64,
    // AMM fields
    pub total_pool: u64,
    pub total_lp_shares: u64,
    pub outcome_pools: Vec<u64>,
    pub protocol_fee: u32,
    pub lp_fee: u32,
    // Common
    pub close_block: u64,
    pub resolved_at: Option<u64>,
    pub winning_outcome: Option<u8>,
    pub created_at: u64,
    pub instance_seed: [u8; 32],
}
```

### MarketType Enum

```rust
pub enum MarketType {
    OrderBook = 0,
    AmmPool = 1,
}
```

### Position (AMM Mode)

```rust
pub struct Position {
    pub version: u8,
    pub position_id: pallas::Base,
    pub market_id: pallas::Base,
    pub owner: PublicKey,
    pub outcome: u8,
    pub amount: u64,
    pub potential_payout: u64,
    pub state: PositionState,
    pub created_at: u64,
    pub instance_seed: [u8; 32],
}
```

### LpShare (AMM Mode)

```rust
pub struct LpShare {
    pub version: u8,
    pub lp_share_id: pallas::Base,
    pub market_id: pallas::Base,
    pub provider: PublicKey,
    pub shares: u64,
    pub earned_fees: u64,
    pub state: LpShareState,
    pub created_at: u64,
    pub instance_seed: [u8; 32],
}
```

## AMM Pricing Formula

The constant-product AMM formula:

```
price = (other_pools × amount) / (pool_for_outcome + amount)

where:
  - other_pools = sum of all outcome pools except the chosen one
  - amount = number of shares being purchased
  - pool_for_outcome = current tokens in the chosen outcome pool
```

### Example: Binary YES/NO Market

```
Initial State:
  - YES pool: 1000 tokens
  - NO pool: 1000 tokens
  - Total pool: 2000 tokens

Alice buys 100 YES shares (params.amount = 100):
  price = (1000 × 100) / (1000 + 100) = 90 tokens (integer division; 90.9 truncated)
  → Position.potential_payout = 90; the child transfer is validated against
    params.amount = 100
  → YES pool increases by params.amount

After Alice's purchase:
  - YES pool: 1100 tokens
  - NO pool: 1000 tokens
  - Total pool: 2100 tokens

Bob buys 100 NO shares (params.amount = 100):
  price = (1100 × 100) / (1000 + 100) = 100 tokens
  → NO pool increases by params.amount

Final State:
  - YES pool: 1100 tokens
  - NO pool: 1100 tokens
  - Total pool: 2200 tokens
```

## State Machines

Every diagram below drew a **`None` start state** until 2026-10-12. No `None` variant exists in
any of the three enums — a record is `MarketState::Open` / `OrderState::Open` /
`PositionState::Active` from the moment it is written. States marked *unreachable* are declared in
the enum and assigned by no handler.

### Market Lifecycle

```
Open ──[ResolveMarket]──> Resolved ──[SettleMarket]──> Settled
```
- **Open** (initial) → **Resolved** (`entrypoint.rs:1557`) → **Settled** (`:1708`).
- **Closed** and **Cancelled** are *unreachable*: both appear only in read-side guards
  (`:1536`, `:1539`), and no handler writes either. The `CloseBlock → Closed` and
  `→ Cancelled (if no resolution)` edges this diagram showed have no code behind them.

### Order Lifecycle (Order-Book Mode)

```
Open ──[MatchOrders]──> Matched
  └───[CancelOrder]───> Cancelled
```
- **Open** (initial) → **Matched** (`:882`, `:884`) or → **Cancelled** (`:1820`).
- **Expired** is declared and never assigned.

### Position Lifecycle (AMM Mode)

```
Active ──[ClaimWinnings]──> Claimed
```
- **Active** (initial) → **Claimed** (`:1485`).
- **Refunded** is declared and never assigned — there is no market-cancellation path that writes
  it, because the `Cancelled` market state it would follow is itself unreachable.

## Composability Details

### BettingStake Integration

**Not implemented as described.** DarkBet Exchange makes no BettingStake child call; the only
child calls any entrypoint enforces are `promissory_note::TransferV1` (0x04). `SettleMarketV1`
records `total_commission` in its update without transferring it to any treasury.

The intended settlement flow was:

```
DarkBet Settlement Flow (design):
1. Determine winner/loser
2. Calculate payout
3. Call BettingStake for settlement authorization
4. Transfer from loser to winner (minus commission)
5. Commission → DAO-Escrow treasury
```

### Oracle Integration

`ResolveMarketV1` takes `market_id`, `winning_outcome`, `oracle_pub`, `oracle_signature` and
`nullifier`. It checks `oracle_pub.x == market.oracle_id` (and `resolve_market.zk` binds
`oracle_pub_x/y` to `oracle_secret`), but it never reads or verifies `oracle_signature` and
makes no Oracle or Attestation child call. `market.winning_outcome` is set to
`Some(params.winning_outcome)`.

The originally described flow was:

```
Resolution Flow (design):
1. Oracle pushes value: PushValue(event_result)
2. Oracle creates attestation: AttestValue(predicate, threshold)
3. DarkBet calls: ResolveMarketV1(oracle_attestation)
4. DarkBet verifies oracle signature
5. Market resolved with outcome
```

### DAO-Escrow Integration

**Not implemented as described.** DarkBet makes no DAO-Escrow child call. No fee accrual is
implemented: `LpShare.earned_fees` stays 0, `RemoveLiquidityV1` withdraws 0 fees, and
`Market::calculate_payout` (the only function applying `protocol_fee`/`lp_fee`) is never
called. `SettleMarketV1` records `total_commission` in its update without transferring it to
any treasury. The 70/30 DAO distribution below is design only:

```
Commission Flow (design):
Protocol Fee (e.g., 1%) ──▶ DAO Treasury
LP Fee (e.g., 2%) ─────────▶ LP Providers

DAO Treasury Distribution:
├── 70% → DAO ops (grants, development)
└── 30% → Endowment (LP protection)
```

## Deprecating Prediction Market

The standalone `prediction_market` contract is deprecated in favor of DarkBet's AMM mode.

**Migration path:**
```rust
// Old prediction_market contract
CreateMarketV1 { /* ... */ }

// New darkbet_exchange with AMM mode
CreateMarketV1 {
    market_type: 1,       // Enable AMM mode
    protocol_fee: 100,   // 1%
    lp_fee: 200,         // 2%
    /* ... */
}
```

## Promissory Note Lifecycle Integration

The DarkBet Exchange is a **token mover** in the Promissory Note ecosystem — it
facilitates order matching and payout distribution via TransferV1.

### Why DarkBet Exchange Uses TransferV1

All DarkBet PN child calls use **TransferV1 (0x04)** exclusively:

| Operation | PN Child Call | What Actually Happens |
|-----------|--------------|----------------------|
| PlaceBackV1 / PlaceLayV1 | TransferV1 | Lock order collateral in contract |
| CancelOrderV1 | TransferV1 | Refund unmatched order collateral |
| SettleMarketV1 | TransferV1 | Transfer winnings to correct side |
| BuyPositionV1 | TransferV1 | Transfer position purchase price to AMM pool |
| AddLiquidityV1 | TransferV1 | Add LP liquidity; one 0x04 child validated for contract id and value_commit |
| RemoveLiquidityV1 | TransferV1 | Return liquidity to provider; one 0x04 child validated for contract id and value_commit |
| ClaimWinningsV1 | TransferV1 | Pay out winning position holder |

This is architecturally correct: DarkBet is a matching and settlement engine — it moves
tokens between participants but does not mint or burn. Tokens are promissory-note commitments
moved by PN transfers; the stablecoin's mint/redeem arms are currently refused
([stablecoin](stablecoin.md) §Status).

### Custody Model

DarkBet holds order collateral in escrow until matching or cancellation. In AMM mode,
LP funds are held in outcome pools. Settlement transfers flow directly between
counterparties (order-book) or from pool reserves (AMM).

### Cross-Contract Validation

Child calls validate both `contract_id` and `value_commit` to prevent routing attacks
and ensure the correct order or payout amount is transferred.

## Security Considerations

1. **Oracle trust**: Market relies on oracle for honest resolution
2. **AMM impermanent loss**: LPs should understand IL risks
3. **Slippage**: Position purchases should include min_payout protection
4. **Nullifier uniqueness**: Prevent double-claims on positions
5. **Settlement atomicity**: Ensure funds transfer is atomic

## See Also

- [DEX Contract](./dex.md) - Matching engine
- [BettingStake Contract](./betting_stake.md) - Liquidity provision
- [Oracle Contract](./oracle.md) - Event resolution
- [DAO-Escrow Contract](./dao_escrow.md) - Governance
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis
- **Betfair-style exchange**: DarkBet supports an order-book mode with back/lay matching where users back outcomes (bet they happen) or lay outcomes (bet they don't), with the exchange matching counterparties. Combined with AMM pool mode for constant-product automated market making.