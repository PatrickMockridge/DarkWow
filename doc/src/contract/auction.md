# Auction Contract Architecture

A privacy-preserving auction contract that composes with the promissory-note contract for payouts; it makes no escrow-contract call. Bids are held in the auction's own state.

## Overview

The contract implements one ascending-price auction flow: `place_bid_v1` requires a bid to exceed the current highest bid and the reserve price before `deadline_block`. There is no auction-type field and no separate sealed-bid or Dutch-auction mode.

The key insight is that the auction contract **composes with** the promissory-note contract for value rather than reimplementing it.

## Composition with PromissoryNote

The auction makes **no call to the escrow contract** — it was documented as composing with escrow, and the
only child calls any entrypoint enforces are `promissory_note::transfer_v1 (0x04)`:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Auction Contract Composition                                │
├─────────────────────────────────────────────────────────────────────────────┤
│   Auction Contract                     PromissoryNote Contract                 │
│   │                                     │                                   │
│   │  SettleAuction ────────────────────>│  promissory_note::transfer_v1     │
│   │  ClaimWinnings ────────────────────>│  promissory_note::transfer_v1     │
│   │  RefundBid ─────────────────────────>│  promissory_note::transfer_v1     │
│   │  (CreateAuction / PlaceBid /         │                                   │
│   │   CloseAuction take no child)        │                                   │
└─────────────────────────────────────────────────────────────────────────────┘
```

Each of the three requires exactly **one** child, and the child's contract id is validated against the
configured promissory-note id. Bids are held in the auction's own state rather than in per-bid escrows.

## State Machines

### Auction State

```
Created ──[PlaceBid]──> Active ──[Close]──> Closed ──[Settle]──> Settled
                                           │
                        ┌──────────────────┴──────────────────┐
                        │                                     │
                  [ClaimWinnings]                      [RefundBid]
                        │                                     │
                        ▼                                     ▼
                   Winner Paid                          Bids Refunded
```

| State | Description | Transitions |
|-------|-------------|-------------|
| Created | Auction created, awaiting bids | → Active (first bid) |
| Active | Accepting bids | → Closed (deadline) |
| Closed | Auction ended | → Settled (all claims) |
| Settled | All funds distributed | Terminal |

### Bid State

`BidState` has exactly four variants and `Won` and `Refunded` are both terminal — there is no
`Claimed` state (the diagram below showed one until 2026-10-12, and `ClaimWinningsV1` moves the
bid to nothing further):

```
Active ──[NewHigherBid]──> Outbid ──[Refund]──> Refunded
   │
   └──[Close]──> Won
```

| State | Description | Transitions |
|-------|-------------|-------------|
| Active | Currently highest bid | → Outbid (new higher bid) |
| Outbid | Another bid is higher | → Refunded (refund claimed) |
| Won | Won the auction | terminal — `ClaimWinningsV1` pays and leaves the bid `Won` |
| Refunded | Bid amount returned | terminal |

## Data Structures

### Auction

```rust
pub struct Auction {
    pub version: u8,
    pub id: AuctionId,                    // h(DOMAIN_COMMITMENT, seller_pub_x, seller_pub_y, asset_id, block_height, nonce)
    pub seller_pubkey: PublicKey,
    pub item_commitment: pallas::Base,    // H(item_description)
    pub reserve_price: u64,               // Minimum bid
    pub asset_id: pallas::Base,
    pub deadline_block: u64,
    pub state: AuctionState,
    pub highest_bid: Option<u64>,
    pub highest_bidder: Option<PublicKey>,
    pub highest_bid_id: Option<BidId>,
    pub bid_count: u64,
    pub created_at: u64,
    pub instance_seed: [u8; 32],
}
```

### Bid

```rust
pub struct Bid {
    pub version: u8,
    pub id: BidId,                        // H(auction_id, bidder_pub, amount, nonce)
    pub auction_id: AuctionId,
    pub bidder_pubkey: PublicKey,
    pub amount: u64,
    pub escrow_id: pallas::Base,          // the raw commitment, not an EscrowId nominal
    pub state: BidState,
    pub created_at: u64,
    pub instance_seed: [u8; 32],
}
```

## Contract Functions

| Function | Opcode | Description |
|----------|--------|-------------|
| `CreateAuctionV1` | `0x00` | Create new auction with item commitment |
| `PlaceBidV1` | `0x01` | Place a bid (recorded in the auction's own state) |
| `CloseAuctionV1` | `0x02` | Close bidding period |
| `ClaimWinningsV1` | `0x03` | Winner claims the auctioned item |
| `SettleAuctionV1` | `0x04` | Settle auction, transfer payment to seller |
| `RefundBidV1` | `0x05` | Refund outbid deposits |

## ZK Circuits

All 6 circuits compiled to `.zk.bin`:

| Circuit | Purpose |
|---------|---------|
| `create_auction.zk` | Prove seller key knowledge and bind `auction_id` |
| `place_bid.zk` | Bind bidder key and `bid_id` |
| `close_auction.zk` | Prove seller key knowledge and bind `tx_binding` (does not check `deadline_block`) |
| `claim_winnings.zk` | Prove winner authorization |
| `settle_auction.zk` | Prove seller receives payment |
| `refund_bid.zk` | Prove outbid bidder receives refund |

### create_auction.zk

**Purpose**: Prove seller key knowledge and bind the auction creation commitment

**Public inputs**: `auction_id`, `tx_binding`, `tx_nonce`

**Circuit**:
```zk
seller_pub = ec_mul_base(seller_secret, NULLIFIER_K);
# Verify seller_pub_x/y matches seller_pub
seller_commitment = poseidon_hash(DOMAIN_COMMITMENT, seller_pub_x, seller_pub_y);
auction_id = poseidon_hash(DOMAIN_COMMITMENT, seller_pub_x, seller_pub_y,
                           asset_id, block_height, nonce);
# Constrain auction_id, tx_binding and tx_nonce; no block/deadline comparison
```

`seller_commitment` is computed but is not a public input.

### place_bid.zk

**Purpose**: Bind the bidder key and `bid_id` (with `tx_binding`) for a bid

**Public inputs**: `bid_id`, `tx_binding`, `tx_nonce`

**Circuit**:
```zk
bidder_pub = ec_mul_base(bidder_secret, NULLIFIER_K);
# Verify bidder_pub_x/y matches bidder_pub
bid_id = poseidon_hash(DOMAIN_COMMITMENT, auction_id, bidder_pub_x, bidder_pub_y,
                       amount, nonce);
# Constrain bid_id, tx_binding and tx_nonce
```

The bid > current highest, reserve-price, and `deadline_block` checks are performed host-side
in `place_bid_v1`, not by the circuit.

## Security Properties

### Bid Privacy
- Bid amounts are stored in the `Bid` record (`amount`) and committed into `bid_id`; there is no escrow contract holding deposits
- Bid identities use public key derivation
- The `escrow_id` field is stored as a raw commitment, but no escrow contract holds deposits

### Bid Binding
- `bid_id = poseidon_hash(DOMAIN_COMMITMENT, auction_id, bidder_pub_x, bidder_pub_y, amount, nonce)`
- Cannot change bid after placement
- Cannot copy another bidder's bid

### No Sniping
- **Requirement**: closing should establish that `deadline_block` was reached.
- **Current status**: neither `close_auction.zk` nor `close_auction_v1` checks `deadline_block`. The circuit proves only seller key knowledge and `tx_binding`, and `close_auction_v1` checks the seller public key and `Active` state, so a seller can close before the deadline.
- Last-second bids allowed
- Explicit seller close required

### Double-Spend Prevention
- Nullifiers for settlement and refunds
- State machine prevents invalid transitions

## Integration Patterns

### With PromissoryNote
The auction integrates with `promissory_note::TransferV1` (0x04) only: `ClaimWinningsV1`,
`SettleAuctionV1` and `RefundBidV1` each carry exactly one `TransferV1` child whose contract
id matches the configured promissory-note id and whose value commitment is validated against
the recorded bid amount. There is no escrow-contract call.

```rust
// ClaimWinningsV1 / SettleAuctionV1 / RefundBidV1 each have one child:
// promissory_note::TransferV1 (0x04), validated for contract id and value commitment.
```

### With DAO Governance
```rust
// Auction house governed by DAO
// Reserve prices set by governance
// Disputes resolved by DAO vote
```

## Comparison

| Feature | Traditional Auction | On-Chain Auction | DarkWow Auction |
|---------|--------------------|--------------------|----------------|----------------|
| Privacy | None | Pseudonymous | Full privacy |
| Bid hiding | Sealed envelope | Commitment only | Amount stored in `Bid` record, committed into `bid_id` |
| Trust | Auction house | Smart contract | ZK-verified |
| Bid binding | Legal | Cryptographic | Cryptographic |
| Reveal | Live | On-chain | ZK-verified |

## See Also

- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis
