# Attestation Contract

A generalized attestation and claims system that provides a reusable module for implementing claim verification patterns across DarkWow contracts.

## Overview

The attestation contract implements a common pattern found in many contracts:

```
Attestor → Attestation → Claimant → Claim → Validation
```

This allows contracts to:
- Create attestations (commitments to claims or conditions)
- Allow claimants to make claims against attestations
- Verify claims using predicates
- Consume claims to prevent replay

## Core Concepts

### Attestation

An **Attestation** is a party's commitment to a claim or condition:

```rust
pub struct Attestation {
    pub version: u8,
    pub id: AttestationId,           // Commitment hash
    pub attestor_pub: PublicKey,     // Who attests
    pub attestor_secret: pallas::Base, // The attestor's secret, bound in the record
    pub claim_type: Predicate,        // Type of claim
    pub claim_data: Vec<pallas::Base>, // The commitment/hash data
    pub metadata: Vec<u8>,             // Optional encrypted metadata
    pub state: AttestationState,      // Active, Revoked, Expired
    pub created_at: u64,
    pub expires_at: Option<u64>,
}
```

### Claim

A **Claim** is a claimant's assertion based on an attestation:

```rust
pub struct Claim {
    pub version: u8,
    pub id: ClaimId,
    pub attestation_id: AttestationId, // Links to the attestation
    pub claimant_pub: PublicKey,
    pub claimant_secret: pallas::Base,
    pub predicate: Predicate,          // What is being proven
    pub evidence_commitment: Vec<u8>,   // H(evidence)
    pub revealed_result: Vec<u8>,       // Minimal result (e.g., true/false)
    pub proof: Vec<u8>,                 // ZK proof
    pub state: ClaimState,              // Pending, Verified, Consumed, Rejected
    pub created_at: u64,
    pub consumed_at: Option<u64>,
}
```

### Predicate

Predicates define what verification is required:

| Predicate | Description |
|-----------|-------------|
| `Matches` | Evidence must match attestation data exactly |
| `GreaterOrEqual` | Value >= threshold |
| `LessOrEqual` | Value <= threshold |
| `Contains` | Data contains a pattern |
| `Custom` | Custom predicate via ZK circuit |

#### The predicate's definition (normative)

The table above names the predicates; this clause is what they **mean**, and
`model::predicate_holds` (`src/contract/attestation/src/model/mod.rs`) is the
one implementation of it. `verify_claim_v1` and `validate_claim_v1` both call
that function — before github issue #3 they each carried their own answer and
the two disagreed, `verify_claim_v1` taking the caller's word for the verdict
from a wire field no circuit witnessed (`params.revealed_result`) and
`validate_claim_v1` recomputing it with `Predicate::Custom => false` and a
`Contains` stub that compared first elements.

Let `evidence` be what the claimant presents and `claim_data` what the
attestor committed to, both `Vec<pallas::Base>`:

- **`Matches`** — `evidence == claim_data`, length included. An attestation of
  two values is not matched by evidence naming one of them.
- **`GreaterOrEqual`** — `evidence[0] >= claim_data[0]`, compared as the
  canonical integer representatives of `pallas::Base` (which is what the
  field's `Ord` compares, and is why this cannot be pushed into a circuit: the
  ZK comparison chips give no such order). `false` if either vector is empty.
- **`LessOrEqual`** — `evidence[0] <= claim_data[0]`, same comparison.
- **`Contains`** — the evidence occurs as a **contiguous run** inside
  `claim_data`. An empty pattern is contained in everything. `false` if the
  pattern is longer than the data.
- **`Custom`** — `false`. There is no host rule for a custom predicate and no
  external verifier in this tree to consult, so the answer is `false` rather
  than a guess: a claim the contract cannot evaluate must not be recorded as
  verified.

The verdict is derived from state the contract holds — the claim's own stored
predicate and evidence, and the attestation's stored `claim_data` — and a
verdict of `false` makes the call **revert** rather than recording
`ClaimState::Rejected`, so a parent requiring this child call as a condition is
enforcing something.

## State Machines

### Attestation State

```
Active ──[Revoke, by the attestor]──> Revoked
    │
    └──[Expire, by the attestor]──> Expired
```

Both transitions are the **attestor's** act: each arm requires a proof of the attestor's key and
compares the published coordinates against the record's `attestor_pub` (OBL-C196). Expiry is not
derived at read time from `expires_at` — `consume`/`validate`/`check_attestation` gate on the
`Expired` state, so the write is the attestor materialising a fact whose block has passed.

### Claim State

```
Pending ──[Verify:valid]──> Verified ──[Consume]──> Consumed
    │
    └──[Verify:invalid]──> (reverts; the claim stays Pending)
```

`ClaimState::Rejected` **exists in the enum and is never assigned.** The invalid-verdict arm
returns `Err` rather than writing the state — its handler carries the comment recording that it
"used to write `ClaimState::Rejected` and return `Ok`", which is the shape this diagram drew. So a
failed verification leaves the claim `Pending` (and re-verifiable) rather than terminal, and
`Rejected` is currently unreachable.

## Contract Functions

| Function | Opcode | Description |
|----------|--------|-------------|
| `CreateAttestationV1` | 0x00 | Attestor creates an attestation |
| `RevokeAttestationV1` | 0x01 | Attestor revokes an attestation |
| `ExpireAttestationV1` | 0x02 | Attestor marks an attestation expired (ZK: proof of the attestor's key, OBL-C196) |
| `CreateClaimV1` | 0x03 | Claimant creates a claim |
| `VerifyClaimV1` | 0x04 | Verify claim (ZK + on-chain) |
| `ConsumeClaimV1` | 0x05 | Mark claim as consumed (prevents replay) |
| `ValidateClaimV1` | 0x06 | Fast path: does the claim currently hold — predicate holds **and** the claim is `Verified` (OBL-C196) |
| — | 0x07 | **Unassigned** — `CheckNotRevokedV1` was removed 2026-10-22: it returned `is_not_revoked: true` unconditionally and its circuit bound only the tx pair. Identity's `VerifyCapabilityV1` reads the revocation marker and is the real check. |
| `DelegateAttestationV1` | 0x08 | Delegate attestation authority |
| `VerifyChainV1` | 0x09 | Multi-step attestation chain verification |
| `UpdateDelegationV1` | 0x0a | Update delegation parameters, by the **delegator** — the original attestation's attestor (ZK, OBL-C196) |
| `AttestSlashV1` | 0x0b | Slash attestor for false attestation |
| `CommitFeeScheduleV1` | 0x0c | Commit to fee schedule for attestation services |
| `CheckAttestationV1` | 0x0d | Resolve an attestation id; the call fails if it names nothing or a non-active attestation |

## Integration Patterns

### Labor Market Integration

Employer attests to a deliverable hash, worker claims completion. Labor Market submits the claim verification as a cross-contract child call:

```
┌─────────────────────────────────────────────────────────────────┐
│                  Labor Market + Attestation Flow                 │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Employer                                                        │
│     │                                                            │
│     │ CreateAttestation(deliverable_hash)                        │
│     ▼                                                            │
│  Attestation(Active) ──────────────────────────────────────────┐│
│                                                                  │
│                                              Worker              │
│                                                 │               │
│                                                 │ CreateClaim() │
│                                                 ▼               │
│                                              Claim(Pending)     │
│                                                 │               │
│  labor_market::SubmitDeliverableV1 (0x02)       │               │
│     │                                           │               │
│     └── child call → attestation::VerifyClaimV1 (0x04)          │
│                      Verifies claim on-chain,                   │
│                      checks evidence_commitment                 │
│                                                 │               │
│  labor_market::SubmitGitDeliverableV1 (0x03)    │               │
│     └── child call → attestation::VerifyClaimV1 (0x04)          │
│                                                                  │
│  Claim consumed, prevents replay                                 │
│                                                                  │
└──────────────────────────────────────────────────────────────────┘
```

### Cross-Contract Call Verification

`VerifyClaimV1 (0x04)` is the primary function called by other contracts as a child call. It provides on-chain attestation verification without requiring the calling contract to understand the attestation's internal state:

- **Labor Market**: `SubmitDeliverableV1 (0x02)` and `SubmitGitDeliverableV1 (0x03)` both require a child call to `VerifyClaimV1 (0x04)`. The calling contract validates `child_call.data[0] != 0x04`.
No DAO-Escrow caller exists: selector `0x0c` (`ResolveDisputeV1`) is retired and absent from `DaoEscrowFunction`, and `dao_escrow` makes no `VerifyClaimV1` child call.

**What the parent's check is worth depends on this contract failing closed.**
No consumer in this tree reads a child call's return data, so a parent can
only enforce a condition whose *violation makes the child revert*. That is
now true of `VerifyClaimV1`: a claim whose predicate does not hold returns an
error instead of writing `ClaimState::Rejected` and returning `Ok` (github
issue #3 — the previous behaviour meant `labor_market::submit_deliverable_v1`
marked a job `Delivered` on a claim nothing had verified, since its only
attestation check is that a `VerifyClaimV1` child call exists and is routed
here). `CheckAttestationV1 (0x0d)` is the other arm built for this purpose,
and says so in its own documentation.

For the complete cross-contract call map, see [Composability](composability.md).

### Tender Integration

Requester attests to competency requirements, bidders claim competency:

```
┌─────────────────────────────────────────────────────────────────┐
│                  Tender + Attestation Flow                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  Requester                                                      │
│     │                                                           │
│     │ CreateAttestation(requirement_commitment)                 │
│     ▼                                                           │
│  Attestation(Active) ──────────────────────────────────────────┐ │
│                                                                   │
│                                              Bidder              │ │
│                                                 │               │ │
│                                                 │ CreateClaim() │ │
│                                                 ▼               │ │
│                                              Claim(Pending)     │ │
│                                                                   │
│  Requester selects winner based on verified claims              │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### Oracle Integration

Attestor (oracle) attests to external data (push model):

```
┌─────────────────────────────────────────────────────────────────┐
│                    Oracle + Attestation Flow                          │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  Oracle                                                         │
│     │                                                           │
│     │ CreateAttestation(price_data)                            │
│     ▼                                                           │
│  Attestation(Active) ──────────────────────────────────────────┐ │
│     │                                                           │
│     │ expires_at: current_block + 100                          │ │
│     │                                                           │ │
│     │                              Consumer                     │ │
│     │                                │                         │ │
│     │                                │ CreateClaim(price)      │ │
│     │                                ▼                         │ │
│     │                             Claim(Verified)               │ │
│     │                                │                         │ │
│     │                                │ ConsumeClaim()          │ │
│     │                                ▼                         │ │
│     │                             Claim(Consumed)               │ │
│                                                                   │ │
└───────────────────────────────────────────────────────────────────┘
```

## ZK Circuits

All 11 circuits compiled to `.zk.bin`:

| Circuit | Purpose |
|---------|---------|
| `create_attestation.zk` | Prove attestor knows secret key; commitment correctly formed |
| `create_claim.zk` | Prove claimant knows secret, attestation exists |
| `verify_claim.zk` | Prove predicate satisfied against attestation data |
| `consume_claim.zk` | Prove claim consumed with nullifier (prevents replay) |
| `delegate_attestation.zk` | Prove valid delegation of attestation authority |
| `verify_chain.zk` | Prove multi-step attestation chain valid |
| `update_delegation.zk` | Prove the delegator can open the key the update names (derive-and-expose; OBL-C196) |
| `expire_attestation.zk` | Prove the attestor can open the key the expiry names (derive-and-expose; OBL-C196) |
| `revoke_attestation.zk` | Prove the attestor can open the key the revocation names (derive-and-expose; OBL-C195) |
| `attest_slash.zk` | Prove attestor submitted false attestation |
| `commit_fee_schedule.zk` | Prove fee schedule commitment correctly formed |

`check_not_revoked.zk` was removed on 2026-10-22 with its endpoint: it bound only the transaction
pair, so it proved nothing about revocation. Identity's `verify_capability` reads the revocation
marker and is the real check.

## Database Trees

| Tree | Purpose |
|------|---------|
| `attestations` | Attestation structs keyed by ID |
| `claims` | Claim structs keyed by ID |
| `nullifiers` | Spent claims to prevent replay |
| `attestation_index` | Index by attestor for lookup |
| `claim_rate_limits` | Rate limiting for claim operations |
| `delegations` | Delegation records for delegated attestation authority |

## Benefits

1. **Code reuse**: Single implementation of claim/attestation logic
2. **Composability**: Contracts can reference each other's attestations
3. **Auditability**: Core pattern audited once
4. **Oracle integration**: Oracle contracts can create attestations
5. **Cross-contract claims**: Claim from contract A's attestation in contract B

## See Also
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis


- [Composability](composability.md) - Cross-contract composition patterns
- [Labor Market Contract](labor_market.md) - Uses attestation for deliverable verification
- [Tender Contract](tender.md) - Uses attestation for competency claims