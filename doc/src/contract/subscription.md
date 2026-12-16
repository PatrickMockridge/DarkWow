# Subscription Contract

Privacy-preserving member subscription service with block-based time locks, DAO treasury, and endowment fund insurance.

## Token Movement

Subscription uses [PromissoryNote](promissory_note.md) `TransferV1` (0x04) child calls for payments: `SubscribeV1` and `RenewV1` each require one `transfer_v1` child value-bound to `plan.price`; `CancelV1` takes no child and performs no refund. `DaoControlV1` requires a `transfer_v1` child only for `EndowmentWithdraw` (value-bound to `amount`); there are no deposit, refund or fee-collection actions. Subscription capabilities are tracked via direct DB state rather than Box primitives.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Subscription Service DAO                          │
│                                                                       │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │  Treasury (subscription fees → governance)                        │ │
│  │  - DAO votes on subscription pricing                            │ │
│  │  - DAO controls fee parameters                                   │ │
│  │  - Endowment share accumulates here                             │ │
│  └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │  Endowment Fund (insurance reserve)                              │ │
│  │  - Covers refunds if service fails                              │ │
│  │  - Grows from endowment_share of each subscription               │ │
│  │  - DAO-controlled drawdown                                       │ │
│  └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │  Subscription Plans (plain `plans` DB tree; no Merkle proof)      │ │
│  │  - Monthly, yearly, premium tiers                                │ │
│  │  - DAO can add/update/deactivate plans                          │ │
│  │  - Plans stored keyed by plan id; no Merkle proof checked         │ │
│  └─────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

## State Machine

```
                    ┌──────────────────────────────────────┐
                    │                                      │
                    │         ┌──────────────┐            │
                    │         │   Active     │            │
    Subscribe ─────►│         │ lock_until   │            │
                    │         │   > current   │            │
                    │         └──────┬───────┘            │
                    │                │                     │
                    │                │ Cancel              │
                    │                ▼                     │
                    │         ┌──────────────┐            │
                    │         │  Cancelled   │            │
                    │         │  no refund  │            │
                    │         └──────┬───────┘            │
                    │                │                     │
                    │         (time passes)                │
                    │                │ lock reached        │
                    │                ▼                     │
                    │         ┌──────────────┐            │
                    │         │   Expired    │            │
                    │         │ never used  │            │
                    │         └──────┬───────┘            │
                    │                │                     │
                    │                │ Renew               │
                    │                ▼                     │
                    │         ┌──────────────┐            │
                    └────────►│   Active     │◄────────────┘
                              │ (new period) │
                              └──────────────┘
```

`CancelV1` marks the subscription `Cancelled` and spends a nullifier; no refund path exists. `SubscriptionState::Expired` is never assigned, and `RenewV1` requires `Active`.

## Trust Model

### Block-Based Time Locks (No Oracle)

DarkWow has deterministic block heights. Subscriptions use block numbers instead of timestamps:

```rust
lock_until_block = current_block + plan.duration_blocks
```

**Advantage over Ethereum**: Miners cannot manipulate block numbers the way they can timestamps. A block number N means "the Nth block in the chain" - not an approximation of time.

### Object Capability Security

The subscription grants a **capability** derived via Poseidon hash:

```rust
capability = PoseidonHash(
    DOMAIN_COMMITMENT = 4,
    subscriber_pub_x, subscriber_pub_y,
    plan_id,
    subscription_id,
    lock_until_block,
    nonce
);
```

**Properties**:
- **Unforgeable**: Only the subscriber knows the secret key
- **Transferable**: Capability can be shared (but tracked via nullifiers)
- **Revocable**: DAO can slash malicious subscribers

### Endowment Fund Insurance

Not implemented. `SubscribeV1` requires one `transfer_v1` child for `plan.price` and stores it as the subscription deposit; `Plan.treasury_share`/`endowment_share` are stored but never read and no endowment account exists.

## Entrypoints

| Function | Opcode | Description |
|----------|--------|-------------|
| `InitializeV1` | `0x00` | Initialize contract with DAO parameters |
| `SubscribeV1` | `0x01` | Create new subscription |
| `CancelV1` | `0x02` | User cancels; marks the subscription Cancelled and spends a nullifier (no refund path; Expired is never assigned) |
| `RenewV1` | `0x03` | Extend subscription period |
| `VerifyAccessV1` | `0x04` | ZK proof of valid subscription |
| `DaoControlV1` | `0x05` | DAO governance actions |
| `UpdateUsageV1` | `0x06` | Update usage counters (rate limiting) |

## Composability: Subscription + DAO-Escrow

No DAO-Escrow integration is implemented: `subscribe.zk`'s only public instances are the subscription id commitment and the tx pair, and the DAO-Escrow fields carried in `SubscribeParamsV1` (`dao_escrow_bulla`, `dao_membership_note`, `dao_escrow_merkle_root`, `dao_merkle_proof`, `dao_leaf_pos`) are not verified by any circuit or child call; the only child call is `promissory_note::transfer_v1`.

The diagram and flow below are design sketches, not implemented behaviour.

### The Pattern

```
┌──────────────────────┐         ┌──────────────────────┐
│     DAO-Escrow       │         │    Subscription       │
│                      │         │                       │
│  ┌────────────────┐  │         │  ┌────────────────┐  │
│  │ pay_premium()  │──┼───┐     │  │ subscribe()    │  │
│  └────────────────┘  │   │     │  └───────┬────────┘  │
│                      │   │     │          │            │
│  State: Merklized    │   │     │  Verifies via:      │
│  Membership tree     │   │     │  ┌────────▼────────┐ │
│                      │   │     │  │ Merkle proof     │ │
│                      │   │     │  │ + expiry check   │ │
│                      │   │     │  │ + pubkey link    │ │
└──────────────────────┘   │     │  └────────────────┘  │
                           │     │                       │
         ┌─────────────────┘     └───────────────────────┘
         │                           │
         │    Cross-Contract         │
         │    ZK Verification       │
         ▼                           ▼
┌─────────────────────────────────────────────────────────┐
│                   Composability                         │
│                                                         │
│  No direct state sharing!                              │
│  Pure Merkle proof verification.                        │
│  Nullifiers prevent double-spending.                   │
└─────────────────────────────────────────────────────────┘
```

### How DAO-Escrow Integration Works

**1. DAO-Escrow Issues Membership** (`pay_premium.zk`):
```zk
# Member pays premium → receives membership note
membership_note = poseidon_hash(
    member_pub_x,
    member_pub_y,
    value,
    asset_id,
    expiry,
    membership_blind,
);

# Note stored in DAO-Escrow's Merkle tree
```

**2. No membership verification exists in `subscribe.zk`** — its only public instances are `derived_id` and the transaction pair; DAO-Escrow membership is not checked.

### Benefits

| Benefit | Description |
|---------|-------------|
| **Insurance Tier** | DAO-Escrow members get subscription discounts |
| **No Trust Assumption** | Subscription verifies, doesn't trust DAO-Escrow |
| **Privacy** | Merkle proofs don't reveal membership details |
| **Atomic Transactions** | Both execute in single transaction |

### Composability Principles

DarkWow's contract composability follows three rules:

1. **Merkle State**: Contract state is Merklized for privacy
2. **ZK Verification**: Other contracts verify via Merkle proofs
3. **Nullifier Namespace**: Shared nullifiers prevent double-spending

This pattern enables:
- Tiered services (member vs non-member pricing)
- Insurance-backed subscriptions
- Cross-contract loyalty programs
- Composable DeFi primitives

## Circuits

### Subscribe V1 (`subscribe.zk`)

**Purpose**: Create a subscription with deposit locked in escrow.

**Proves** (what the circuit actually `constrain_instance`s — `derived_id`, `tx_binding` and
`tx_nonce`; the list previously claimed a DAO-Escrow membership Merkle proof, and no such
instance exists):
1. `subscription_id` is the commitment derived from the prover's own inputs (`derived_id`)
2. The transaction binding pair, `tx_binding` and `tx_nonce`

**Public inputs** (the circuit's instances, exactly):
- `derived_id` — the subscription commitment
- `tx_binding`, `tx_nonce` — the transaction binding pair

Everything else in the call — subscriber key, plan id, deposit, asset id, `lock_until_block` — is a
witness consumed by the circuit, not a public input. There is no plan-registry root and no
DAO-Escrow membership note or membership root in `subscribe.zk`.

### Verify Access V1 (`verify_access.zk`)

**Purpose**: Prove subscription is valid for access control.

**Proves**:
1. Subscriber knows the secret key
2. The derived capability hash matches the capability carried in the call
3. The host separately checks that the stored subscription is `Active` and
   `current_block < lock_until_block`

**Use Cases**:
- Gated content access
- Service authentication
- API rate limiting

## Access Capability

`verify_access.zk` proves a capability hash over `(subscriber_pub_x, subscriber_pub_y, plan_id,
subscription_id, lock_until_block, nonce)` with domain `DOMAIN_COMMITMENT`. The host compares it
with `Subscription::access_capability` and checks that the stored subscription is `Active` and
`current_block < lock_until_block`. No tier or bitmask is checked by the circuit; the leftover
`permissions_claimed` and `permissions` fields are not read by `verify_access_v1`.

## Cross-Chain Integration

### Atomic Swap Flow

```
Ethereum                          DarkWow
    │                                 │
    │  1. Lock ETH in HTLC            │
    │     (hash of DarkWow secret)     │
    │ ───────────────────────────────►│
    │                                 │  2. Reveal secret
    │                                 │     Atomic swap executes
    │                                 │     SubscribeV1 called
    │                                 │
    │  3. Claim ETH with secret       │  4. Subscription activated
    │◄────────────────────────────────│
```

No bridge integration exists in the subscription contract; `SubscribeV1` verifies only a `promissory_note::transfer_v1` child and no bridge deposit.

See [Bridge Contract](bridge.md) for full cross-chain transfer details.

## Integration with Existing Contracts

| Component | Integration Point |
|-----------|-------------------|
| `promissory_note` | Plan payments (`SubscribeV1`/`RenewV1`) and `DaoControlV1` EndowmentWithdraw |
| `dao_escrow` | Governance for subscription parameters |
| `dao_escrow` | Treasury and endowment fund management |
| `bridge` | No bridge integration exists |
| `bridge` | No cross-chain payment integration exists |

## MVP Status

| Component | Status | Notes |
|-----------|--------|-------|
| Subscribe circuit | ✅ Complete | instances `derived_id`, `tx_binding`, `tx_nonce` — **no** DAO-Escrow integration |
| VerifyAccess circuit | ✅ Complete | instances `derived_capability`, `tx_binding`, `tx_nonce` — **no** block-expiry or Merkle instance |
| DAO treasury integration | ❌ **Absent** | no `MODE_TREASURY`, no `MODE_*` of any kind, and no `dao_escrow` child call |
| Endowment fund | ❌ **Absent** | same |
| Escrow-only mode | ❌ **Absent** | same |
| Cross-chain payment | ❌ **Absent** | no `bridge` reference in the entrypoint |

**Every "Notes" cell in this table described a mechanism the contract does not have**, and the six
rows all read ✅ Complete until 2026-10-12 (`F-551`). What subscription actually does: `subscribe.zk`
proves the subscriber's `subscription_id` commitment and the tx pair, and `verify_access.zk` proves
a derived capability and the tx pair. `subscribe`'s *params* carry a `dao_escrow_bulla` and a
`dao_escrow_merkle_root`, which is where the DAO-Escrow claims came from — the fields exist and the
contract uses neither. The capability it verifies is its own circuit's, not identity's (see
[identity.md](identity.md), whose caller table listed subscription for the same reason).


**No DAO-Escrow mode is supported.** The three bullets that stood here until 2026-10-12
(`MODE_ESCROW`, `MODE_TREASURY`, `MODE_TREASURY_ENDOWMENT`) name constants that occur nowhere in
`src/contract/subscription`, and that `dao_escrow` no longer defines — its `modes` module of bare
`u8` constants was replaced by the `EndowmentMode` enum (`Escrow = 0`, `Treasury = 1`,
`TreasuryEndowment = 2`), and the old names survive in dao_escrow only as a diagram in a comment.
The design is real and lives in `dao_escrow`; subscription does not consume it.

## Security Considerations

1. **Block finality**: Subscription locks depend on DarkWow's consensus. If chain reorganizes, the block number could change.

2. **DAO trust**: The endowment fund requires trustworthy DAO governance. A malicious DAO could drain the fund.

3. **Endowment sufficiency**: If many subscriptions are cancelled simultaneously, the endowment must have sufficient reserves.

4. **Capability transfer**: Once a capability is revealed (for access), it could be used by anyone who sees it.

## See Also
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis


- [Object Capability Model](https://en.wikipedia.org/wiki/Object_capability_model)
- [DAO-Escrow Contract](dao_escrow.md)
- [Opcodes Reference](../arch/zk/opcodes.md)
- [Complete Opcode Universe](../arch/zk/opcode_universe.md)
- [Escrow Contract](escrow.md)
