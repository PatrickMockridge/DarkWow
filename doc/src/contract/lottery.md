# Lottery Contract

A provably fair, privacy-preserving lottery contract supporting custom configurations and presets for UK National Lottery (6/59), a simplified Powerball (5/69 single range), Superenalotto-style 6/90 (`simple_690_config`), and Neighborhood (3/10). No EuroMillions preset exists.

## Overview

The lottery contract implements a **parimutuel** betting system where:
- Players purchase tickets by committing to number selections
- A prize pool accumulates from ticket sales (minus house edge)
- Winning numbers are drawn using blockchain entropy
- Winners share the prize pool based on matched numbers

**Key Design Principle**: A lottery cannot pay out what it does not have. The jackpot is always a percentage of the actual collected prize pool, not a fixed amount.

## Economic Model

### Parimutuel Pool Structure

```
Gross Pool = Σ(ticket_price) for all sold tickets
House Share = Gross Pool × (house_edge_bp / 10000)
Prize Pool = Gross Pool − House Share
```

### Tiered Prize Distribution

Each prize tier receives a percentage of the prize pool:

| Tier | Matches | Pool % | Winner Share (intended) |
|------|---------|--------|--------------|
| Jackpot | All N | 50% | Prize Pool × 50% / num_winners |
| 2nd | N−1 | 25% | Prize Pool × 25% / num_winners |
| 3rd | N−2 | 10% | Prize Pool × 10% / num_winners |
| 4th | N−3 | 2.5% | Prize Pool × 2.5% / num_winners |

**Implementation status:** `calculate_prize` computes
`(prize_pool × payout_percent / 10000) / max(ticket_count, 1)`: it divides each tier's share by
the total number of tickets sold, not by the number of winners in that tier.

### Why Parimutuel?

Consider a lottery with $1M in ticket sales and 25% house edge:
- Gross Pool: $1,000,000
- House Share: $250,000
- Prize Pool: $750,000

If 4 players match 6 numbers:
- Each winner receives: $750,000 × 50% / 4 = $93,750

**This is mathematically sustainable** because payouts derive from actual collections.

### Alternative: Fixed Jackpots

Fixed jackpots (e.g., "always pay $10M regardless of sales") require:
1. **Pre-committed capital**: House or investors put up money upfront
2. **Reinsurance**: Third parties absorb excess risk
3. **Cross-subsidization**: Smaller prizes funded by jackpot losses

These mechanisms work but introduce counterparty risk and undermine the trustless premise.

## Contract Functions

| Opcode | Function | Description |
|--------|----------|-------------|
| 0x00 | InitializeV1 | House creates new lottery round |
| 0x01 | BuyTicketV1 | Player commits to ticket numbers |
| 0x02 | DrawWinnersV1 | House draws winning numbers |
| 0x03 | RevealTicketV1 | Player reveals to claim |
| 0x04 | ClaimPrizeV1 | Winner claims prize |
| 0x05 | ExpireLotteryV1 | House closes, claims unclaimed |

## State Machine

`LotteryState` has **three** variants. There is no `TICKETS_SOLD` state — buying a ticket does not
change the lottery's state, and this diagram drew a four-state machine until 2026-10-12.

```
┌─────────────┐   DrawWinners   ┌─────────────────┐   ExpireLottery   ┌─────────────┐
│ INITIALIZED │ ──────────────▶ │  WINNERS_DRAWN  │ ────────────────▶ │   EXPIRED   │
└─────────────┘                 └─────────────────┘                   └─────────────┘
       ▲                                ▲
       │ BuyTicket (no state change)    └── RevealTicket
```

## Data Structures

### LotteryConfig

```rust
struct LotteryConfig {
    num_picks: u8,           // N: how many numbers player picks
    number_range: u8,        // M: numbers from 1 to M
    house_edge_bp: u32,      // House edge in basis points
    ticket_price: u64,       // Cost per ticket
    prize_tiers: Vec<PrizeTierConfig>,
}

struct PrizeTierConfig {
    matches_needed: u8,      // e.g., 6 for jackpot
    payout_percent: u32,      // % of prize pool (basis points)
    roll_to_next: bool,      // Unclaimed rolls over
}
```

### Standard Configurations

| Name | Picks | Range | House Edge | Odds (1 in) |
|------|-------|-------|------------|-------------|
| UK National | 6 | 59 | 25% | 45,057,474 |
| US Powerball (simplified) | 5 | 69 | 30% | 11,238,513 |
| Superenalotto | 6 | 90 | 20% | 622,614,630 |
| Neighborhood | 3 | 10 | 10% | 1,000 |

The Powerball preset is simplified to a single 5/69 range (no separate Powerball draw);
`simple_690_config` is the Superenalotto-style 6/90 preset. No EuroMillions preset is shipped.

## Drawing Algorithm

Winning numbers use block hash entropy via the [Entropy Module](./entropy.md) (`dwow_sdk::crypto::entropy`):

```rust
use dwow_sdk::crypto::entropy::draw_unique_range;

// Draw N unique numbers from 1 to M
let numbers = draw_unique_range(block_hash, seed_nonce, num_picks, number_range);
```

This uses LCG-based without-replacement sampling to ensure unique picks.

See [Entropy Module](./entropy.md) for security levels and cumulative PoW entropy.

## Privacy Model

### Commitment Scheme

Players commit to tickets without revealing numbers:

```
commitment = PoseidonHash(
    PoseidonHash(...PoseidonHash(lottery_id, n1), n2...), nN,
    nonce
)
```

This allows:
- **Hidden tickets**: Numbers are not public during sale phase
- **Reveal later**: Player can prove they held specific numbers
- **ZK verification**: (Future) ZK proofs can verify matches without revealing

### Commit-Reveal Flow

1. **Buy Ticket**: Player commits `H(numbers, nonce)` → ticket stored
2. **Draw Winners**: House draws numbers → stored on-chain
3. **Reveal**: Player reveals numbers + nonce → match count verified
4. **Claim**: Winner provides ZK proof of match → receives payout

   **Implementation status:** A claim must verify match entitlement, but `ClaimPrizeV2` only
   proves knowledge of the ticket secret/commitment: it computes
   `poseidon_hash(4, ticket_id, ticket_secret)` without comparing it to the stored
   `Ticket.commitment`. `claim_prize_v1` trusts caller-supplied `params.tier` and
   `params.matches`; `winning_numbers` are fetched but ignored, no winning-number or
   match-count validation is enforced, and `params.tier` is only bounds-checked as an index
   into `prize_tiers`.

## The Lottery Problem Space

Lottery sits **between** BettingStake and Insurance in the DarkWow risk capital spectrum:

```
┌─────────────────────────────────────────────────────────────────────┐
│                    RISK CAPITAL SPECTRUM                              │
├─────────────────┬─────────────────────┬─────────────────────────────┤
│   BETTINGSTAKE  │       LOTTERY       │         INSURANCE            │
├─────────────────┼─────────────────────┼─────────────────────────────┤
│ Fixed odds      │ Parimutuel pool     │ Indemnity-based             │
│ Bounded max     │ Variable jackpot    │ Catastrophic risk           │
│ loss per bet    │ Can exceed pool     │ Pool can be insufficient     │
├─────────────────┼─────────────────────┼─────────────────────────────┤
│ Max payout      │ Jackpot may need    │ Major catastrophe           │
│ known before    │ capital buffer       │ requires reinsurance        │
│ bet placed      │ (BettingStake)      │                              │
├─────────────────┼─────────────────────┼─────────────────────────────┤
│ Works natively  │ Bridge solution:    │ True insurance for          │
│ with staking    │ BettingStake as     │ Powerball-scale jackpots    │
│                 │ capital backstop    │                              │
└─────────────────┴─────────────────────┴─────────────────────────────┘
```

### Why Lottery is the Bridge

| Aspect | BettingStake | Lottery | Insurance |
|--------|--------------|---------|----------|
| Odds | Fixed (e.g., 35:1) | Pool-based (variable) | Event-based |
| Max payout | Known pre-event | Exceeds pool possible | Theoretically unlimited |
| Capital need | Bounded (max × odds) | Bounded + buffer | Catastrophe modeling |
| Risk profile | Low-medium | Medium-high | High/catastrophic |

For small/neighborhood lotteries, BettingStake works well:
- Fixed ticket count limits max payout
- Pool accumulation is predictable

For large lotteries (Powerball-scale), BettingStake is a **band-aid** and true insurance/reinsurance is needed.

## Insurance Integration

Lotteries present well-defined risks ideal for insurance underwriting:

### Risk Profile

| Risk Type | Description | Mitigation |
|-----------|-------------|-------------|
| Jackpot Hit Early | Large payout before pool grows | Reinsurance |
| Pool Volatility | Prize pool variance between draws | Capital reserves |
| Fraud | Fake/fabricated tickets | ZK proof verification |
| Operator Deficit | House can't pay winners | Bonded house |

### Insurance Company Use Cases

1. **Underwrite Large Jackpots**
   - Insurance stakes against pool for large potential payouts
   - Earns premium for bearing jackpot risk
   - Only pays if jackpot actually hits

2. **Yield Farming**
   - Provide liquidity for prize pool
   - Earn house edge share
   - Positive expected value with law of large numbers

3. **Cross-Lottery Reinsurance**
   - Distribute jackpot risk across multiple lotteries
   - Diversified risk portfolio
   - Lower capital requirements per lottery

See [Insurance Market Contract](./insurance_market.md) for underwriter infrastructure.

## Promissory Note Lifecycle Integration

The Lottery contract is a **token mover** in the Promissory Note ecosystem — it holds
ticket payments in a prize pool and distributes winnings via TransferV1.

### Why Lottery Uses TransferV1

All Lottery PN child calls use **TransferV1 (0x04)** exclusively:

| Operation | PN Child Call | What Actually Happens |
|-----------|--------------|----------------------|
| BuyTicketV1 | TransferV1 | Player transfers ticket price to prize pool |
| ClaimPrizeV1 | TransferV1 | Contract pays winner's share from prize pool |
| ExpireLotteryV1 | TransferV1 | House claims half the prize pool (placeholder; actual unclaimed remainder is not tracked) |

This is architecturally correct: the Lottery contract manages a parimutuel pool of
existing tokens. It does not mint or burn — tokens are promissory-note commitments moved by PN
transfers; the stablecoin's mint/redeem arms are currently refused
([stablecoin](stablecoin.md) §Status).

### Custody Model

The Lottery contract holds ticket payments in the prize pool until the draw. Payouts
are bounded by actual ticket sales (parimutuel model), ensuring the contract can never
owe more than it holds. Unclaimed prizes are intended to revert to the house on expiry;
currently `ExpireLotteryV1` does not track actual claims, `calculate_unclaimed` assumes 50%
unclaimed and returns `prize_pool / 2`, and the house is transferred
`prize_pool - unclaimed_rollover` (half the pool, not the actual unclaimed remainder).

### Cross-Contract Validation

Child calls validate both `contract_id` and `value_commit` to prevent routing attacks
and ensure the correct ticket or payout amount is transferred.

## Related
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis
 Contracts

- [Entropy Module](./entropy.md) - Provably fair randomness for all betting contracts
- [Insurance Market](./insurance_market.md) - Underwriter infrastructure for risk markets
- [BettingStake](./betting_stake.md) - Capital staking for betting games
- [DarkToshi Dice](./darktoshi_dice.md) - Commit-reveal gambling with house edge
- [Roulette](./roulette.md) - Fixed-odds betting (native BettingStake fit)
- [Baccarat](./baccarat.md) - Multi-round card game contract
- [Native Token](../dev/contracts/native_token.md) - Consensus-first native token

## Status

- [x] Contract implementation (6 functions)
- [x] ZK circuits (compiled and functional; basic commitment/nulling verified)
- [x] Standard lottery presets
- [x] Custom configuration support
- [ ] Full ZK proof verification for reveal — the `reveal_ticket` circuit is registered, so what
      remains is the proof's *use* on the reveal path
- [x] Merkle tree for ticket commitments — `tickets_smt` / `tickets_roots`
      (`LOTTERY_CONTRACT_TICKETS_SMT_TREE`), declared in `manifest.toml`
- [x] Integration tests — `tests/integration.rs`, six `#[test]` functions, plus
      `tests/zk_circuit_test.sh`

Three boxes were unchecked here until 2026-10-12, and two of the three describe work that is
present (`F-551`). A reader checking items off a stale list re-does what exists and, worse, may
conclude the ticket tree is unbuilt when the contract's whole ticket-holding model rests on it.
