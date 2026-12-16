# Escrow Contract MVP

Privacy-preserving conditional payment contract. Funds are locked in a commitment and released to the seller upon proof of knowledge of a secret, or returned to the buyer after a timeout.

## Composition

The escrow composes with two genesis O-Cap primitives (it is the one contract in this
family whose composition is implemented — `drain_protection`, `betting_stake`,
`labor_market` and `relayer_endowment` declare Purse and call it nowhere):

- **Purse**: Fund requires two children — `promissory_note::transfer_v1 (0x04)` and `Purse::DepositV1 (0x01)` — to lock the escrowed amount. The Purse contract tracks the balance via Pedersen commitment, so the escrow needs no value arithmetic of its own.
- **Box** (×1): the seller holds a claim Box and Claim calls `Box::TakeV1` to consume it. The Box contract handles nullifier replay internally. There is no refund Box: `RefundV1` requires exactly **one** child, `promissory_note::transfer_v1 (0x04)`, and takes no Box. **The claim Box is named by a one-way tag, not by its contents preimage**: `TakeV1` publishes `box_tag = poseidon(4, box_id, contents_commit)`, and `ClaimV1` derives the claim Box's id from the escrow's own `id`/`value` (`CLAIM_BOX_ID_DOMAIN`) and its tag from that id and the escrow's `claim_box_contents`, then compares. A different box carrying a chosen contents commitment is refused; neither the id nor the contents is published, though a party that can derive the escrow's public create params can compute the link, so this is a pseudonym and not secrecy.

Implementation gap: in `escrow_fund_process_instruction_v1`, the two children are checked only for count, selectors (`0x04`, `0x01`) and contract ids; the child params are not decoded and `validate_child_value_commit` is not called, so nothing verifies that the children lock `escrow.value`. The stated requirement that the children lock the escrowed amount stands unmet.

See [Purse](purse.md) and [Box](box.md) for the genesis primitives.

## The Problem: Trust in Commerce

Traditional escrow requires a trusted third party:
- **Bank/Escrow Service**: Holds funds, releases on dispute resolution
- **Problem**: Single point of failure, privacy violation, counterparty risk
- **Alternative**: Smart contracts, but public visibility reveals sensitive terms

**What if you could have trustless escrow with privacy?**

## Our Solution: Hashed Timelock Escrow

```
┌─────────────────────────────────────────────────────────────────────┐
│                  Escrow Contract Flow                                │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   BUYER                                    SELLER                     │
│      │                                        │                      │
│      │  1. Create Escrow                      │                      │
│      │     value + timeout                     │                      │
│      │──────────────────────────────→         │                      │
│      │                                        │                      │
│      │  2. Fund Escrow                        │                      │
│      │     (locks funds in commitment)         │                      │
│      │──────────────────────────────→         │                      │
│      │                                        │                      │
│      │                    3. Claim Funds     │                      │
│      │                    (proves knowledge  │                      │
│      │                     of seller_secret)  │                      │
│      │←──────────────────────────────────────│                      │
│                                                                       │
│   BUYER (fallback)                          SELLER                     │
│      │                                        │                      │
│      │  4. Refund (after timeout)            │                      │
│      │     (proves current_block >= timeout) │                      │
│      │←──────────────────────────────────────│                      │
│                                                                       │
└─────────────────────────────────────────────────────────────────────┘
```

## Trust Model: Hashed Timelock (Variant 3)

Three variants exist in the wild. DarkWow uses Variant 3:

| Variant | Claim Mechanism | Refund Mechanism | Trust Model |
|---------|-----------------|------------------|-------------|
| **V1: Secret Hash** | Reveal secret R | Timeout only | Seller must reveal R to claim |
| **V2: Hashlock** | H(R) = preimage | Timeout only | Atomic swap via hash preimage |
| **V3: Public Key** | Prove knowledge of seller_secret | Timeout + buyer_secret | No secret reveal required |

**Why Variant 3?**
- Seller claims without revealing secret (unlike V1)
- Buyer can always recover after timeout (unlike V2)
- Both parties have cryptographic guarantees

## Privacy Properties

| What You Reveal | What Stays Hidden |
|-----------------|-------------------|
| Escrow exists (commitment) | Value (in Pedersen commitment) |
| Claim or refund occurred (nullifier) | Which party claimed |
| Timeout passed (block check) | Actual amounts |
| Parties (public keys derived from secrets) | Real identities |

## State Machine

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Escrow State Machine                             │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   Created ──[Fund]──> Funded ──[Claim]──> Claimed                    │
│     │                 │                │                            │
│     │                 │                └──[Refund]──> Refunded       │
│     │                 │                                             │
│     │                 └──[Cancel]──> Cancelled                        │
│     │                                                                   │
│     └── (timeout never reached)                                        │
│                                                                       │
└─────────────────────────────────────────────────────────────────────┘
```

| State | Description | Who Can Transition |
|-------|-------------|-------------------|
| **Created** | Escrow created, not yet funded | Buyer → Fund or Cancel |
| **Funded** | Value locked in commitment | Seller → Claim, Buyer → Refund (after timeout) |
| **Claimed** | Seller claimed funds | Terminal state |
| **Refunded** | Buyer refunded after timeout | Terminal state |
| **Cancelled** | Buyer cancelled before funding | Terminal state |

## Contract Functions

| Function | ID | Description |
|----------|-----|-------------|
| InitializeV1 | 0x00 | Initialize escrow contract state |
| CreateEscrowV1 | 0x01 | Create new escrow commitment |
| FundV1 | 0x02 | Fund escrow with Pedersen commitment |
| ClaimV1 | 0x03 | Seller claims funds with secret proof |
| RefundV1 | 0x04 | Buyer refunds after timeout |
| CancelV1 | 0x05 | Buyer cancels before funding |

## ZK Circuits

### create_escrow.zk

Proves the escrow commitment is correctly formed:
- **Public inputs** (in `constrain_instance` order): `commitment`, `seller_commitment`, `tx_binding`, `tx_nonce`
- **Private inputs**: `buyer_pub_x, buyer_pub_y, seller_pub_x, seller_pub_y, value, asset_id, timeout, buyer_secret, tx_commitment`
- **Commitments**: `seller_commitment = poseidon_hash(DOMAIN_COMMITMENT, seller_pub_x, seller_pub_y)` and
  `commitment = poseidon_hash(DOMAIN_COMMITMENT, buyer_pub_x, buyer_pub_y, seller_commitment, value, asset_id, timeout)`

The formula here previously read `H(buyer_pub.x, buyer_pub.y, seller_pub.x, seller_pub.y, value,
asset_id, timeout)` — no `DOMAIN_COMMITMENT` tag, and the seller's raw coordinates where the
circuit hashes a pre-computed `seller_commitment` instead. A client hashing the documented form
produces a commitment the circuit does not accept.
- **Verification**: Public key derivation + commitment hash

### fund.zk

Proves the value commitment is valid:
- **Public inputs** (in `constrain_instance` order): `value_commit.x`, `value_commit.y`, `escrow_id`, `merkle_root`, `tx_binding`, `tx_nonce`
- **Private inputs**: `value`, `value_blind`, `merkle_leaf_pos`, `merkle_path`, `tx_commitment`
- **Verification**: Pedersen commitment `C = value * G + value_blind * H`, plus a Merkle proof that `escrow_id` is in the escrows tree

### claim.zk

Proves the seller legitimately claims funds:
- **Public inputs** (in `constrain_instance` order): `escrow_id`, `escrow_seller_commitment`, `spent_nullifier`, `tx_binding`, `tx_nonce`
- **Private inputs**: `seller_pub_x`, `seller_pub_y`, `seller_secret`, `tx_commitment`
- **Verification**:
  1. `seller_commitment = poseidon_hash(DOMAIN_COMMITMENT, seller_pub_x, seller_pub_y)` must equal `escrow_seller_commitment` (the escrow record's `seller_pubkey`)
  2. `spent_nullifier = poseidon_hash(DOMAIN_NULLIFIER, escrow_id, seller_secret)`

The row above it previously listed `seller_pub_x`, `seller_pub_y` as the public inputs; the circuit
exposes the **commitment** made from them, not the coordinates.

### refund.zk

Proves the buyer legitimately refunds:
- **Public inputs** (in `constrain_instance` order): `escrow_id`, `timeout`, `current_block`, `buyer_pub_x`, `buyer_pub_y`, `spent_nullifier`, `tx_binding`, `tx_nonce`
- **Private inputs**: `buyer_secret`, `tx_commitment`
- **Verification**:
  1. `buyer_pub = buyer_secret * G` matches escrow.buyer_pubkey
  2. `spent_nullifier = poseidon_hash(DOMAIN_NULLIFIER, escrow_id, buyer_secret)`
  3. timeout is **not** proved in-circuit; the host enforces `current_block >= escrow.timeout` in `escrow_refund_process_instruction_v1`

### cancel.zk

Proves the buyer legitimately cancels before funding:
- **Public inputs** (in `constrain_instance` order): `escrow_id`, `buyer_pub_x`, `buyer_pub_y`, `cancel_nullifier`, `tx_binding`, `tx_nonce`
- **Private inputs**: `buyer_secret`, `tx_commitment`
- **Verification**:
  1. `buyer_pub = buyer_secret * G` matches the public inputs (and the entrypoint checks it against escrow.buyer_pubkey)
  2. `cancel_nullifier = poseidon_hash(DOMAIN_NULLIFIER, escrow_id, buyer_secret)`

**All five circuits end with `tx_binding`, `tx_nonce`** — the last two instances, in that order.
The layouts above omitted the pair (`OBL-C198`).

## Opcode Requirements

**Good news: No new opcodes needed for MVP!**

| Circuit | Opcodes Used | Status |
|---------|-------------|--------|
| `create_escrow.zk` | `poseidon_hash`, `ec_mul_base`, `ec_get_x`, `ec_get_y`, `constrain_equal_base` | Existing |
| `fund.zk` | `ec_mul_short`, `ec_mul`, `ec_add`, `ec_get_x`, `ec_get_y` | Existing |
| `claim.zk` | `ec_mul_base`, `poseidon_hash`, `constrain_equal_base` | Existing |
| `refund.zk` | `ec_mul_base`, `ec_get_x`, `ec_get_y`, `poseidon_hash`, `constrain_equal_base` | Existing |

The `refund.zk` circuit does not prove the timeout; the host enforces `current_block >= escrow.timeout` in `escrow_refund_process_instruction_v1`.

## Reasoned Opcodes

### `LessThanStrict(a, b)` (Constrain-Only)

Not used by the escrow circuits: `refund.zk` previously carried `less_than_strict(timeout, current_block)`, but both operands were prover-supplied witnesses and the timeout is enforced by the host (`current_block >= escrow.timeout` in `escrow_refund_process_instruction_v1`).

**See also**: [zkVM Primitive Layer](../arch/zk/zkvm_primitives.md) for the full mathematical reasoning behind comparison opcodes.

## Use Cases

### Trustless OTC Trade
```rust
// Alice wants to sell 1000 DRKW for 1 ETH to Bob
// Neither trusts the other

// Step 1: Alice creates escrow
let escrow = CreateEscrowBuilder::new()
    .buyer_pubkey(bob_pubkey)
    .seller_pubkey(alice_pubkey)
    .value(1000)
    .asset_id(DRKW_ASSET_ID)
    .timeout(current_block + 1000)  // ~1 week
    .build()?;

// Step 2: Alice funds escrow (locks 1000 DRKW)

// Step 3a: Alice claims — proves she knows seller_secret
//           Gets the 1000 DRKW

// OR Step 3b: After timeout, Bob refunds — proves timeout passed
//             Gets the 1000 DRKW back
```

### Conditional Payment
```rust
// Contractor delivers work to Client
// Payment released on proof of delivery

// Step 1: Client creates escrow for contract amount
// Step 2: Client funds escrow
// Step 3: Contractor delivers (off-chain)
// Step 4: Client approves → Contractor claims
// OR Step 4: Dispute → Timeout → Client refunded
```

### Time-Locked Gift
```rust
// Parent locks funds for child, accessible after age 18

// Step 1: Parent creates escrow with child as buyer
// Step 2: Parent funds escrow
// Step 3: After timeout (when child is 18), child refunds to themselves
```

## Architecture

The escrow contract source is in `src/contract/escrow/`. See the contract [README](../../../src/contract/escrow/README.md) for the full architecture.

```
src/contract/escrow/
├── proof/                    # ZK proof circuits (.zk files)
│   ├── create_escrow.zk  # Commitment creation
│   ├── fund.zk           # Value commitment
│   ├── claim.zk          # Seller claim
│   ├── refund.zk         # Buyer refund (with timeout)
│   └── cancel.zk         # Buyer cancel before funding
├── src/
│   ├── client/              # Builder structs
│   ├── entrypoint.rs        # WASM entrypoint
│   ├── error.rs             # Error types
│   ├── lib.rs               # Contract definitions
│   └── model/               # Data structures
└── README.md
```

## Integration with PromissoryNote, Purse and Box

Escrow moves value through the genesis composition primitives. It does **not** emit spend-hook calls:
the spend-hook design this section used to describe was replaced by PN + Purse (Fund) and PN + Box
(Claim).

| Endpoint | Children (in order) | What each does |
|---|---|---|
| `FundV1` (0x02) | `promissory_note::TransferV1` (0x04), `purse::DepositV1` (0x01) | Moves the note and locks the funded amount in a genesis `Purse` |
| `ClaimV1` (0x03) | `promissory_note::TransferV1` (0x04), `box::TakeV1` (0x02) | Releases the note and consumes the seller's claim `Box` by nullifier |
| `RefundV1` (0x04) | `promissory_note::TransferV1` (0x04) | Returns the note on the refund path |

Escrow owns only the state machine (Created → Funded → Claimed/Refunded) and the ZK proofs for each
transition; the value and its custody live in PN's commitment ledger and the Purse. There is no
standalone value pool and no Phase-2 future integration — the composition above is the implemented
design.

## Security Considerations

### Double-Spend Prevention
The `spent_nullifier = H(escrow_id, secret)` ensures:
- Claim and Refund are mutually exclusive
- Only one of them can succeed
- The first one to be finalized wins

### Timeout Integrity
The host enforces `current_block >= escrow.timeout` in `escrow_refund_process_instruction_v1`:
- Buyer cannot refund before timeout
- Seller cannot be prevented from claiming before timeout
- Block proposers cannot manipulate `current_block` (they're authenticated)

### Value Privacy
Pedersen commitment `C = value * G + blind * H` ensures:
- On-chain value is hidden
- Commitment is binding (can't change value after commit)
- Opening the commitment reveals value + blind

## Comparison

| Feature | Traditional Escrow | Smart Contract (Public) | DarkWow Escrow |
|---------|-------------------|------------------------|---------------|
| Privacy | Full privacy | Zero (terms visible) | Full (commitment only) |
| Trust | Third party | Trustless, public | Trustless, private |
| Customizability | Limited | Full | Full |
| Counterparty risk | High (escrow hack) | Zero | Zero |
| Auditability | Limited | Full | Partial (ZK-verified) |

## Implementation Status

**Full MVP** — All 6 functions and 5 ZK circuits implemented, compiled, and functional.

| Circuit | Binary | Status |
|---------|--------|--------|
| `create_escrow.zk` | `create_escrow.zk.bin` | Compiled — commitment formation verified in-circuit |
| `fund.zk` | `fund.zk.bin` | Compiled — Pedersen value commitment verified |
| `claim.zk` | `claim.zk.bin` | Compiled — seller secret proof + nullifier derivation |
| `refund.zk` | `refund.zk.bin` | Compiled — buyer secret proof + nullifier (timeout checked by host) |
| `cancel.zk` | `cancel.zk.bin` | Compiled — buyer cancels before funding |

### What's Done

1. **ZK Circuit Compilation**: All 5 circuits compiled to `.zk.bin` via zkas
2. **Entry Point Implementation**: Full `get_metadata()` + `process_instruction()` wired with ZK proof verification
3. **State Management**: 5-state state machine (Created → Funded → Claimed/Refunded/Cancelled) with 30 error variants
4. **Composition**: Fund uses PN `TransferV1` + Purse `DepositV1`; Claim uses PN `TransferV1` + Box `TakeV1`; Refund uses PN `TransferV1`. There is no standalone value pool and no spend-hook path.

## References

- [DarkWow Escrow README](../../../src/contract/escrow/README.md)
- [DarkWow DAO Escrow Contract](./dao_escrow.md)
- [PromissoryNote Contract](promissory_note.md)
- [zkVM Primitive Layer](../arch/zk/zkvm_primitives.md)
- [Field Arithmetic Constraints](../arch/zk/field_arithmetic.md)

## See Also

- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis
