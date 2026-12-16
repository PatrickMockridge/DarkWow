# Sealed Bid Tender Contract Architecture

A privacy-preserving tendering system that combines sealed-bid auctions with attestation-based competency verification and labor market integration.

## Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        Project Tender System                                   │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│   ATTESTATION/            SEEDED BID           LABOR            TAU         │
│   COMPETENCY             TENDER               MARKET                          │
│   Contract                Contract             Contract          Task Manager     │
│       │                    │                   │                │            │
│       │                    │                   │                │            │
│       ▼                    ▼                   ▼                ▼            │
│  ┌─────────┐        ┌─────────┐        ┌─────────┐        ┌─────────┐    │
│  │ Attest  │        │ Create  │        │ Create  │        │ Create  │    │
│  │ skills  │───────>│ tender  │        │ job     │        │ task    │    │
│  │ & track │        │         │        │         │        │         │    │
│  └─────────┘        │         │        │         │        │         │    │
│                      │ Submit  │        │ Accept  │        │ Start   │    │
│                      │ sealed  │───────>│ bid     │───────>│ work    │    │
│                      │ bids    │        │         │        │         │    │
│                      │         │        │ Deliver │        │ Complete│    │
│                      │ Reveal │        │ work    │───────>│ deliver │    │
│                      │ bids    │        │         │        │ ables  │    │
│                      │         │        │ Confirm │        │         │    │
│                      │ Select │        │ payment │        │         │    │
│                      │ winner │───────>│         │        │         │    │
│                      └─────────┘        └─────────┘        └─────────┘    │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Key Innovation: Sealed Bids + Attestation Verification

Unlike a standard auction where only price matters, sealed bid tendering allows:
- **Price-only bids**: Pure auction mode
- **Attested competency + Price bids**: Select based on verified skills + cost
- **DAO governance**: Community can select winner via vote

## Attestation Integration

**Not implemented as described.** Tender carries `attestation_id` on the `Tender` and `claim_id` on the `Bid` but does not call or verify the [Attestation Contract](./attestation.md); the only child-call check is `SubmitBidWithCapabilityV1`'s requirement of one `Identity::VerifyCapabilityV1` (0x06) child. The flow below illustrates the intended interaction:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Tender + Attestation Flow                                     │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  Requester                                                                  │
│     │                                                                       │
│     │ CreateAttestation(requirement_commitment)                              │
│     ▼                                                                       │
│  Attestation(Active)                                                         │
│     │                                                                       │
│     │ attestation_id                                                        │
│     │                                                                       │
│     │◄──────────────────────────────── CreateTender(tender, attestation_id) │
│     │                                                                       │
│     │                              Worker                                   │
│     │                                 │                                     │
│     │                                 │ CreateClaim(evidence_commitment)    │
│     │                                 ▼                                     │
│     │                              Claim(Verified)                          │
│     │                                 │                                     │
│     │                                 │ claim_id                            │
│     │                                 │                                     │
│     │◄── SubmitBid(tender_id, claim_id, encrypted_amount)                  │
│     │                                                                       │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Tender State Machine

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          Tender State Machine                                 │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  Created ──[SubmitBid]──> Bidding ──[Close]──> Revealed ──[Select]──> Awarded │
│                                                │                            │
│                                                │                            │
│                                        [Cancel Tender]                       │
│                                                │                            │
│                                                ▼                            │
│                                           Cancelled                          │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Bid State Machine

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            Bid State Machine                                  │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  Sealed ──[Reveal]──> Revealed ──[Accept]──> Accepted                       │
│    │                           │                                            │
│    │                           └──[Reject]──> Rejected                       │
│                                                                              │
│  (Expired — a variant no handler assigns; see below)                          │
└─────────────────────────────────────────────────────────────────────────────┘
```

`BidState::Expired` is declared (`= 4`) and **never set** — no entrypoint assigns it, and there is
no timeout handler that writes it, so an unrevealed bid stays `Sealed` rather than expiring. The
`[Timeout] ──> Expired` edge this diagram drew until 2026-10-12 has no code behind it.

## Integration with Existing Contracts

### With Attestation

**Note:** The Tender contract does not make these Attestation calls or verify `claim_id`; it only stores `attestation_id` and `claim_id`. The example describes the Attestation contract's own API.

Workers prove competency via attestation claims:
```rust
// Requester creates attestation for competency requirements
let attestation_id = attestation::create_attestation(
    attestor: requester_pubkey,
    claim_type: Predicate::Matches,
    claim_data: vec![requirement_commitment],
)?;

// Worker creates claim proving they meet requirements
let claim_id = attestation::create_claim(
    attestation_id,
    claimant: worker_pubkey,
    predicate: Predicate::Matches,
    evidence_commitment: worker_competency_commitment,
)?;

// Worker submits bid with claim_id
let bid = SubmitBidParamsV1 {
    claim_id,
    // ...
};
```

### With Labor Market

There is no `CreateJobBuilder` in the codebase. Job creation is built from
`labor_market::client::create_job::{CreateJobV1CallData, create_job_v1_proof}` and
`CreateJobParamsV1`; `create_job_v1` requires two children — `promissory_note::TransferV1`
(0x04) and `Attestation::CheckAttestationV1` (0x0d) — and binds `employer_pub_x/y` and
`attestation_id` in ZK. The employer creates the job; the `Job` record stores the
employer/worker public keys and `payment_amount` in plaintext alongside `payment_commit`.

### With Tau

Task tracking throughout:
```rust
// Tau integration
tau.create_task(Task {
    title: tender.title,
    description: tender.specification,
    assignee: winner_pubkey,
    project: tender.project_id,
    due: tender.delivery_deadline,
});

// Progress tracked via tau commands
tau.start(task_id);
tau.comment(task_id, "milestone 1 complete");
tau.stop(task_id);
```

## Data Structures

### Tender

```rust
pub struct Tender {
    pub version: u8,
    pub id: TenderId,
    pub requester_pub_x: pallas::Base,
    pub requester_pub_y: pallas::Base,
    pub title: String,
    pub specification: pallas::Base,     // Hash of spec document
    pub attestation_id: pallas::Base,   // Attestation for competency requirements
    pub min_bid: u64,
    pub max_bid: u64,
    pub bid_deadline: u64,
    pub reveal_deadline: u64,
    pub delivery_deadline: u64,
    pub state: TenderState,
    pub selected_bid_id: Option<BidId>,
    pub bid_count: u64,
    pub created_at: u64,
    pub required_capability: Option<[u8; 32]>,
    pub required_dag_id: Option<[u8; 32]>,
}

pub enum TenderState {
    Created = 0,
    Bidding = 1,
    Revealed = 2,
    Awarded = 3,
    Cancelled = 4,
}
```

### Bid

```rust
pub struct Bid {
    pub version: u8,
    pub id: BidId,
    pub tender_id: TenderId,
    pub bidder_pub_x: pallas::Base,
    pub bidder_pub_y: pallas::Base,
    pub amount: u64,
    pub claim_id: pallas::Base,         // Stored; not verified by tender
    pub encrypted_payload: Vec<u8>,     // Encrypted bid details
    pub state: BidState,
    pub revealed_amount: Option<u64>,
    pub created_at: u64,
}

pub enum BidState {
    Sealed = 0,
    Revealed = 1,
    Accepted = 2,
    Rejected = 3,
    Expired = 4,
}
```

## ZK Circuits

### submit_bid.zk

**Purpose**: Bind the bidder key and `bid_id` for a sealed bid

**Public Inputs**:
- `bidder_pub_x`
- `bidder_pub_y`
- `tender_id`
- `bid_id`
- `tx_binding`
- `tx_nonce`

**Witnesses**:
- `bidder_secret`
- `amount`
- `bid_nonce`

**Circuit**:
```zk
bidder_pub = ec_mul_base(bidder_secret, NULLIFIER_K);
# Verify derived bidder_pub_x/y match the public inputs
range_check(64, amount);
bid_id = poseidon_hash(DOMAIN_COMMITMENT, tender_id, bidder_pub_x, bidder_pub_y, amount, bid_nonce);
# Constrain bidder_pub_x, bidder_pub_y, tender_id, bid_id, tx_binding, tx_nonce
```

`claim_id` is not checked by the circuit.

### reveal_bid.zk

**Purpose**: Reveal sealed bid amount

**Requirement**: reveal must respect `reveal_deadline`.

**Current status**: Neither `reveal_bid.zk` nor `reveal_bid_v1` checks `reveal_deadline`. The
circuit proves bidder key knowledge, range-checks `revealed_amount` as 64-bit, and exposes
`tender_id`, `bid_id`, `revealed_amount`, bidder coordinates and tx binding; `reveal_bid_v1`
checks only state, nullifier, and `revealed_amount == bid.amount`.

**Public Inputs**:
- `tender_id`
- `bid_id`
- `revealed_amount`
- `bidder_pub_x`
- `bidder_pub_y`
- `tx_binding`
- `tx_nonce`

**Circuit**:
```zk
bidder_pub = ec_mul_base(bidder_secret, NULLIFIER_K);
# Verify derived bidder_pub_x/y match the public inputs
range_check(64, revealed_amount);
# Constrain tender_id, bid_id, revealed_amount, bidder_pub_x/y, tx_binding, tx_nonce
# No deadline witness or less_than_strict
```

### select_winner.zk

**Purpose**: Requester selects winning bid

**Public Inputs**:
- `tender_id`
- `winner_bid_id`

**Circuit**:
```zk
# Verify requester authorized
# Verify winner bid was revealed
```

## Contract Functions

| Function | Opcode | Description |
|----------|--------|-------------|
| `CreateTenderV1` | 0x00 | Create new tender (references attestation) |
| `SubmitBidV1` | 0x01 | Submit sealed bid with claim_id |
| `RevealBidV1` | 0x02 | Reveal bid amount |
| `CloseTenderV1` | 0x03 | Close bidding period |
| `SelectWinnerV1` | 0x04 | Select winning bid |
| `CancelTenderV1` | 0x05 | Cancel tender |
| `RejectBidV1` | 0x06 | Reject a bid |
| `CreateTenderWithCapabilityV1` | 0x07 | Create a tender record carrying optional `required_capability`/`required_dag_id` (no proof path or client builder; manifest declares no proof) |
| `SubmitBidWithCapabilityV1` | 0x08 | Submit bid with O-Cap proof |

## Privacy Properties

Bid amounts are not hidden on-chain. The contract stores the bid amount and bidder public-key
coordinates in the `Bid` record at submission; `reveal_bid_v1` only checks
`params.revealed_amount == bid.amount` and records the `Revealed` state.

| What Is On-Chain | Visibility |
|------------------|------------|
| Tender exists | Tender fields, including `attestation_id`, are stored in the `Tender` record |
| Bid submission | `amount`, `bidder_pub_x/y` and `claim_id` are stored in the `Bid` record |
| Bid reveal | The amount was already stored; reveal records `revealed_amount` and state `Revealed` |
| Winner selected | Selected bid id is stored on the tender |

## Breaking Changes (v2)

- **Removed**: `Tender.requirement_commitment` - replaced with `Tender.attestation_id`
- **Removed**: `Bid.competency_commitment` - replaced with `Bid.claim_id`
- Workers now prove competency with a **capability** — `submit_bid_with_capability_v1` requires an
  `identity::VerifyCapabilityV1` (0x06) child. The `claim_id` field is carried, and no entrypoint calls
  attestation; the verification is identity's

## Comparison

| Feature | Traditional Tender | DarkWow Tender |
|---------|-------------------|---------------|
| Bid privacy | Sealed envelope | Cryptographically sealed |
| Competency check | KYC documents | Attestation claims |
| Winner selection | Single criteria | Multi-criteria (skill + price) |
| Dispute resolution | Central authority | DAO governance |
| Task tracking | Separate system | Tau integration |
| Payment release | Escrow service | Labor market integration |

## Use Cases

### Open Tender (Community Funded)
```rust
// DAO creates tender for grant work
let attestation_id = attestation::create_attestation(
    attestor: dao_pubkey,
    claim_type: Predicate::Matches,
    claim_data: vec![dao_member_commitment],
)?;

let tender = CreateTenderBuilder::new()
    .title("ZK Documentation")
    .specification(doc_hash)
    .attestation_id(attestation_id)
    .min_bid(1000)
    .max_bid(10000)
    .bid_deadline(current_block + 1000)
    .reveal_deadline(current_block + 1100)
    .build()?;
```

### Private Tender (Select Bidders)
```rust
// Only pre-approved workers can bid
let attestation_id = attestation::create_attestation(
    attestor: requester_pubkey,
    claim_type: Predicate::Custom,
    claim_data: vec![competency_requirement],
)?;

let tender = CreateTenderBuilder::new()
    .title("Smart Contract Audit")
    .specification(spec_hash)
    .attestation_id(attestation_id)
    .build()?;
```

### Competency-Weighted Auction
```rust
// Winner selected by: highest_composite_score
// composite_score = bid_amount * competency_multiplier
// competency_multiplier = verified_skills / required_skills
```

## Integration Flow

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                     Complete Project Flow                                     │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  REQUESTER                          SYSTEM                                     │
│     │                                                                         │
│     │  1. Create Attestation (requirements)                                  │
│     │───────────────────────────────────────────────────────────────────────>│
│     │                                                                         │
│     │  2. Create Tender (spec + attestation_id)                              │
│     │───────────────────────────────────────────────────────────────────────>│
│     │                                                                         │
│  WORKERS                                                                         │
│     │  3. Create Claim (attestation)                                         │
│     │───────────────────────────────────────────────────────────────────────>│
│     │                                                                         │
│     │  4. Submit sealed bid with claim_id (Tender contract)                  │
│     │───────────────────────────────────────────────────────────────────────>│
│     │                                                                         │
│     │  5. Reveal bids (after deadline)                                        │
│     │───────────────────────────────────────────────────────────────────────>│
│     │                                                                         │
│  REQUESTER                          │                                         │
│     │  6. Select winner              │                                         │
│     │────────────────────────────────>│                                        │
│     │                                 │                                         │
│     │                    7. Create job (Labor Market)                         │
│     │<───────────────────────────────────────────────────────────────────────│
│     │                                 │                                         │
│     │                    8. Accept and start work                              │
│     │<───────────────────────────────────────────────────────────────────────│
│     │                                 │                                         │
│     │                    9. Create task (Tau)                                │
│     │<───────────────────────────────────────────────────────────────────────│
│     │                                 │                                         │
│     │                    10. Track progress (Tau commands)                    │
│     │<───────────────────────────────────────────────────────────────────────│
│     │                                 │                                         │
│     │  11. Submit deliverable (Labor Market)                                 │
│     │────────────────────────────────>│                                        │
│     │                                 │                                         │
│     │  12. Confirm + Release payment                                          │
│     │<───────────────────────────────────────────────────────────────────────│
│     │                                 │                                         │
│     │                    13. Complete task (Tau)                             │
│     │<───────────────────────────────────────────────────────────────────────│
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Files

```
src/contract/tender/
├── proof/
│   ├── create_tender.zk
│   ├── submit_bid.zk
│   ├── reveal_bid.zk
│   └── select_winner.zk
├── src/
│   ├── lib.rs
│   ├── entrypoint.rs
│   ├── model/mod.rs
│   ├── error.rs
│   └── client/mod.rs
└── README.md
```

## See Also
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis


- [Attestation Contract](./attestation.md) - Generalized attestation and claims
- [Labor Market Contract](./labor_market.md) - Job execution after tender award
- [Tau Task Manager](../misc/tau.md)
