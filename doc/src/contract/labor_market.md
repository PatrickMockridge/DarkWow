# Labor Market Contract Architecture

A job/labor market built on DarkWow primitives: escrow for payments, DAO for dispute resolution, and attestation for deliverable verification.

## Composition

**Not implemented as described.** The crate defines `LABOR_CONTRACT_PURSE_CONTRACT_ID` but
never writes it to its info tree or uses it; no entrypoint calls Purse. The child calls the code
actually enforces are:

| Entrypoint | Child call |
|---|---|
| `create_job_v1` | **two**: `promissory_note::transfer_v1 (0x04)` + `attestation::CheckAttestationV1 (0x0d)` |
| `confirm_delivery_v1`, `refund_v1`, `cancel_job_v1` | `promissory_note::transfer_v1 (0x04)` |
| `submit_deliverable_v1`, `submit_git_deliverable_v1` | `attestation::VerifyClaimV1` |
| `dispute_v1` | `dao_escrow::ProposeClaimV1` |
| `create_job_with_milestones_v1`, `confirm_milestone_v1`, `create_job_with_milestones_and_capability_v1`, `create_job_with_capability_v1` | `promissory_note::transfer_v1 (0x04)` |
| `initiate_dispute_v1` | `dao_escrow::ProposeClaimV1 (0x07)` |
| `accept_job_with_capability_v1` | `identity::VerifyCapabilityV1 (0x06)` |

So the payment is a promissory-note transfer held by the job record, verification is
attestation's, and disputes go to **dao_escrow** — not to `escrow`, despite the design note
above this section naming escrow for payments.

The composition the contract is being built toward: job payment escrow tracked in a Purse,
with `CreateJob` calling `Purse::DepositV1` to lock the employer's payment and
`ConfirmDelivery` calling `Purse::WithdrawV1` to release to the worker, the contract
validating only that the child call targets the correct genesis Purse ContractId.

## Design Goals

1. **Trustless payments**: Employer deposits payment, worker delivers, payment releases only on confirmation
2. **Attestation-based verification**: Deliverables verified via the attestation contract
3. **Multiple delivery types**: Generic (zip hash) and Git (commit hash)
4. **Dispute resolution**: DAO governance handles contested jobs
5. **Privacy**: Payment amounts should be hidden via Pedersen commitments and parties derived
   from secrets. **Current status:** `Job` stores `payment_amount` and
   `employer_pubkey`/`worker_pubkey` in plaintext alongside `payment_commit`, so amounts and
   party keys are visible on-chain.

## Composability

Labor Market composes with four other contracts via cross-contract child calls in a single DarkTree transaction. For a detailed explanation of the child call mechanism, see [Composability](composability.md).

### Wired Cross-Contract Calls

```
┌─────────────────────────────────────────────────────────────────────────┐
│              Labor Market Cross-Contract Child Calls                      │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│  labor_market::AcceptJobWithCapabilityV1 (0x0d)                         │
│      │                                                                   │
│      └── child[0] → identity::VerifyCapabilityV1 (0x06)                 │
│                     Validates worker holds required capability on-chain  │
│                                                                          │
│  labor_market::SubmitDeliverableV1 (0x02)                               │
│  labor_market::SubmitGitDeliverableV1 (0x03)                            │
│      │                                                                   │
│      └── child[0] → attestation::VerifyClaimV1 (0x04)                   │
│                     Verifies deliverable matches pre-committed hash      │
│                                                                          │
│  labor_market::DisputeV1 (0x05)                                         │
│  labor_market::InitiateDisputeV1 (0x0b)                                 │
│      │                                                                   │
│      └── child[0] → dao_escrow::ProposeClaimV1 (0x07)                   │
│                     Escalates dispute to DAO governance                  │
│                                                                          │
│  labor_market::CreateJobV1 (0x00)                                       │
│  labor_market::ConfirmDeliveryV1 (0x04)                                 │
│  labor_market::RefundV1 (0x06)                                          │
│  labor_market::CancelV1 (0x07)                                          │
│  labor_market::CreateJobWithCapabilityV1 (0x0c)                         │
│      │                                                                   │
│      └── child[0] → promissory_note::TransferV1 (0x04)                         │
│                     Payment escrow / transfer / refund                   │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

### Validation Pattern

Every function that accepts child calls validates them in the `instruction` phase (before any state mutation):

```rust
let this_call = &calls[call_idx];
if this_call.children_indexes.len() != 1 {
    return Err(LaborMarketError::InvalidChildrenIndexes.into())
}
let child_call = &calls[this_call.children_indexes[0]].data;
if child_call.data[0] != EXPECTED_FUNCTION_CODE {
    return Err(LaborMarketError::InvalidChildCall.into())
}
```

If the child call has the wrong function code, the entire transaction is rejected atomically — no state is mutated.

## Attestation Integration

The labor market uses the [Attestation Contract](./attestation.md) for deliverable verification:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    Labor Market + Attestation Flow                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  Employer                                                                   │
│     │                                                                       │
│     │ CreateAttestation(deliverable_hash)                                   │
│     ▼                                                                       │
│  Attestation(Active)                                                        │
│     │                                                                       │
│     │ attestation_id                                                        │
│     │                                                                       │
│     │◄──────────────────────────────── CreateJob(job, attestation_id)      │
│     │                                                                       │
│     │                              Worker                                   │
│     │                                 │                                     │
│     │                                 │ CreateClaim(evidence_commitment)   │
│     │                                 ▼                                     │
│     │                              Claim(Verified)                          │
│     │                                 │                                     │
│     │                                 │ claim_id                            │
│     │                                 │                                     │
│     │◄── SubmitDeliverable(job_id, claim_id)                              │
│     │                                                                       │
└─────────────────────────────────────────────────────────────────────────────┘
```

## State Machine

Each edge below is the guard its handler enforces — three of them accept more than the
`Delivered`-only shape an earlier version of this diagram drew, and Cancel accepts less:

```
Created ──[Accept]──> InProgress ──[Deliver]──> Delivered ──[ConfirmDelivery]──> Confirmed
   │                      │                         │
   │                      ├────[Dispute]────────────┤
   │                      ├────[Refund]─────────────┤
   │                      │                         │
   └──[CancelJob]──> Cancelled      [Dispute] / [Refund] ──> Disputed / Refunded
         (Created only)                   │
                                          ▼
                                    DAO Resolution
                                          │
                             ┌────────────┴────────────┐
                        Release                    Refund
```

| Handler | Accepted states | Writes |
|---|---|---|
| `confirm_delivery_v1` | `Delivered` | `Confirmed` |
| `dispute_v1` | `Delivered` **or** `InProgress` | `Disputed` |
| `refund_v1` | `InProgress` **or** `Delivered` | `Refunded` |
| `cancel_job_v1` | `Created` **only** | `Cancelled` |

So **Cancel is not reachable from `Delivered`** — it cancels a job before any worker accepts it —
while Dispute and Refund both reach back to `InProgress`.

## Delivery Verification

### Generic (Zip Hash)

**Attestation**: Employer creates attestation with `claim_data = [deliverable_hash]`

**Claim**: Worker creates claim with `evidence_commitment = poseidon_hash(zip_file)`

**Verification**: Attestation contract verifies `evidence_commitment == claim_data[0]`

**Flow**:
1. Worker computes `poseidon_hash(zip_file)` locally
2. Worker creates claim on attestation with evidence_commitment
3. Worker submits deliverable with claim_id
4. Contract verifies claim is valid via attestation contract
5. Employer confirms delivery

### Git (Commit Hash)

**Attestation**: Employer creates attestation with `claim_data = [expected_commit_hash]`

**Claim**: Worker creates claim with `evidence_commitment = poseidon_hash(submitted_commit)`

**Verification**: Attestation contract verifies commit hash matches

**Flow**:
1. Worker pushes commit to repo
2. Worker creates claim with `evidence_commitment = poseidon_hash(git_commit_SHA)`
3. Worker submits deliverable with claim_id
4. Attestation contract verifies commit hash matches

**Git Benefits**:
- Tamper-evident (changing files changes hash)
- Timestamped (proves work existed at specific time)
- Full audit trail

## ZK Circuit Design

All circuits use **proven opcodes only**:

- `ec_mul_base`: Public key derivation
- `poseidon_hash`: Commitments, nullifiers
- `constrain_equal_base`: Equality checks

No grey-market opcodes (`LessThanOrEqual`, `IsEqualBase`).

### Key Circuits

All 9 circuits compiled to `.zk.bin`:

| Circuit | Public Inputs | Proves |
|---------|-------------|--------|
| `create_job.zk` | employer_pub, attestation_id | Employer knows secret |
| `accept_job.zk` | job_id, worker_pub | Worker knows secret |
| `accept_job_with_capability.zk` | spent_nullifier, job_id, worker_pub_x, worker_pub_y, capability_id, tx_binding, tx_nonce | Worker knows a secret matching the exposed pubkey and derives a tagged `ACCEPT_WITH_CAP_TAG` nullifier; the capability predicate is not proved here and the capability check is host-side (not fully enforced) |
| `submit_deliverable.zk` | spent_nullifier, job_id, worker_pub_x, worker_pub_y, tx_binding, tx_nonce | Worker knows a secret matching the exposed pubkey and derives a tagged `SUBMIT_TAG` nullifier; assignment, deadline, claim validity and claim_id binding are host-side (and not fully enforced) |
| `submit_git_deliverable.zk` | spent_nullifier, job_id, worker_pub_x, worker_pub_y, tx_binding, tx_nonce | Same, with tagged `GIT_SUBMIT_TAG` nullifier; assignment, deadline, claim validity and claim_id binding are host-side (and not fully enforced) |
| `confirm_delivery.zk` | job_id, employer_pub, nullifier | Employer authorizes release |
| `milestone_payment.zk` | spent_nullifier, job_id, employer_pub_x, employer_pub_y, milestone_payment_amount, tx_binding, tx_nonce | Employer knows the secret; the amount is 64-bit bounded; the transaction is bound. **It proves nothing about a milestone** — no index is a public input, and no index reaches any circuit. Which milestone a payment is for, and that the amount is the job's recorded figure for it, are enforced host-side by `confirm_milestone_v1` (register OBL-C207, OBL-C96) |
| `dispute.zk` | spent_nullifier, job_id, disputer_pub_x, disputer_pub_y, dispute_reason_hash, tx_binding, tx_nonce | Disputer knows a secret for the exposed pubkey and derives a tagged nullifier; it proves neither party membership nor `dao_bulla` |
| `refund.zk` | spent_nullifier, job_id, employer_pub_x, employer_pub_y, refund_amount, tx_binding, tx_nonce | Employer knows a secret for the exposed pubkey and derives a tagged nullifier; no deadline check |

*(Corrected 2026-10-08: the `milestone_payment.zk` row read `job_id, milestone_id, employer_pub, nullifier` over "Milestone completed, employer authorizes payment" — two claims and neither true, since that circuit has no milestone input and consults no milestone state. The `accept_job_with_capability.zk`, `submit_deliverable.zk`, `submit_git_deliverable.zk`, `dispute.zk` and `refund.zk` rows have since been re-verified against their `.zk` files; the remaining rows are abbreviations of their circuits' instance lists rather than corrections owed — two of `create_job.zk`'s five, for instance — and none has been re-verified against its `.zk`; that re-verification is what `OBL-C207` records as unmeasured.)*

**Refund status:** `refund.zk` has no deadline check, and `refund_v1` neither checks
`deadline_block` nor compares the caller public key to the job's employer. The requirement stands
that refunds enforce both the deadline and employer authorization.

## Dispute Resolution Flow

```
1. Either party calls DisputeV1
   └── Job moves to Disputed state

2. DAO governance receives dispute
   └── Proposal created with job details

3. DAO votes:
   ├── Release to worker: "Work was completed satisfactorily"
   ├── Refund to employer: "Work not delivered / unsatisfactory"
   └── Split: "Partial completion agreed"

4. DAO executes resolution
   └── auth_calls releases funds accordingly
```

## Security Considerations

1. **Attestation binding**: The attestation_id is committed in `create_job.zk`. Worker cannot bypass attestation verification.

2. **Claim verification**: Deliverables must be backed by a valid attestation claim bound to the job. **Current status:** `submit_deliverable_v1` and `submit_git_deliverable_v1` only check the child's selector (`0x04`), its contract id (the stored attestation id), and that `params.claim_id != 0`; they never decode the child or bind its `claim_id`/`attestation_id` to `params.claim_id` or `job.attestation_id`. (The Attestation child verifies its own claim predicate, but it may be any valid claim/attestation.)

3. **Deadline enforcement**: Deadlines must be enforced. **Current status:** no `labor_market` circuit contains `less_than_strict` or any deadline logic, and no handler checks `deadline_block` against the current block.

4. **Double-submission prevention**: Nullifiers prevent worker from submitting multiple times.

5. **Authorization**: Only employer can confirm or refund. Only assigned worker can submit deliverable. **Current status:** the handlers do not compare caller public keys to the `Job`'s stored `employer_pubkey`/`worker_pubkey`, so this authorization is not enforced host-side.

6. **DAO as arbiter**: Disputes go to governance, not a single party.

## Breaking Changes (v2)

- **Removed**: `Job.deliverable_hash` - replaced with `Job.attestation_id`
- **Removed**: `SubmitDeliverableParamsV1.deliverable_hash` - replaced with `claim_id`
- **Removed**: `SubmitGitDeliverableParamsV1.commit_hash` - replaced with `claim_id`
- **Added**: Workers must create attestation claim before submitting deliverable

## Future Improvements

1. **Milestone payments**: Implemented via `CreateJobWithMilestonesV1` (0x08), `SubmitMilestoneV1` (0x09), `ConfirmMilestoneV1` (0x0a). The `milestone_payment.zk` circuit is compiled and registered. Milestones are now populated from params (fixed bug: previously `create_job_with_milestones_apply_v1` used empty `vec![]` instead of `params.milestones`).
2. **Reputation system**: Track worker performance across jobs
3. **Escrow tiers**: Different trust levels for different payment amounts
4. **Time tracking**: For ongoing hourly work, integrate with subscription
5. **Arbitration marketplace**: Multiple DAOs can compete to handle disputes

## O-Cap Integration (Capability-Aware Jobs)

With O-Cap authorization (Identity contract opcodes 0x04-0x08, including `VerifyCapabilityV1` 0x06), jobs can require workers to prove specific capabilities without revealing identity.

### New Function IDs

| ID | Function | Description |
|----|----------|-------------|
| `0x0c` | `CreateJobWithCapabilityV1` | Create job requiring worker capability |
| `0x0d` | `AcceptJobWithCapabilityV1` | Accept job with capability proof |
| `0x0e` | `CreateJobWithMilestonesAndCapabilityV1` | Milestone job with capability requirement |

### How It Works

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                O-Cap Labor Market Flow                                           │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  IDENTITY CONTRACT (O-Cap):                                                 │
│     │                                                                       │
│     │  RegisterCapability("can_work_on_freelance_jobs"):                    │
│     │    - requires: credential.professional_license                       │
│     │    - requires: predicate(experience >= 3)                             │
│     │                                                                       │
│     │  IssueCapability(worker, "can_work_on_freelance_jobs"):               │
│     │    - Worker proves qualifications via ZK                            │
│     │    - Hides: name, employer, exact experience                          │
│     │                                                                       │
│     ▼                                                                       │
│  EMPLOYER creates job:                                                      │
│     │                                                                       │
│     │  CreateJobWithCapabilityV1(                                          │
│     │    required_capability_id: can_work_on_freelance_jobs,               │
│     │    ...                                                                │
│     │  )                                                                    │
│     ▼                                                                       │
│  WORKER accepts job:                                                       │
│     │                                                                       │
│     │  AcceptJobWithCapabilityV1(                                          │
│     │    capability_proof: VerifyCapabilityV1(can_work_on_...),          │
│     │    ...                                                                │
│     │  )                                                                    │
│     │                                                                       │
│     Result: Worker identity hidden, only capability verified                 │
│                                                                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Job Struct Extension

```rust
pub struct Job {
    // ... existing fields ...
    /// Required capability ID for workers (None = any worker can accept)
    pub required_capability_id: Option<[u8; 32]>,
    /// Required DAG ID for multi-path qualification (None = no DAG requirement)
    pub required_dag_id: Option<[u8; 32]>,
}
```

### Use Cases

| Job Type | Capability Required | DAG Path |
|----------|---------------------|----------|
| Senior Developer | `can_work_as_senior_dev` | CS Degree OR Industry Certs + 5yrs exp |
| Medical Consultant | `can_consult_healthcare` | License + Board Cert + 5yrs exp |
| Legal Advisor | `can_provide_legal_advice` | Bar membership + JD + 3yrs exp |
| Financial Auditor | `can_audit_finance` | CPA OR CA + Experience + References |

### ZK Circuit: `accept_job_with_capability.zk`

The circuit (`AcceptJobWithCapabilityV2`) proves that the worker knows the secret for the exposed
`worker_pub_x`/`worker_pub_y`, derives a tagged `ACCEPT_WITH_CAP_TAG` `spent_nullifier`, and
exposes `job_id`, `worker_pub_x`, `worker_pub_y`, `capability_id`, `tx_binding` and `tx_nonce`.
It does **not** prove a capability predicate result or that the worker holds an O-Cap credential.

```zk
worker_pub = ec_mul_base(worker_secret, NULLIFIER_K);
constrain_equal_base(ec_get_x(worker_pub), worker_pub_x);
constrain_equal_base(ec_get_y(worker_pub), worker_pub_y);
spent_nullifier = poseidon_hash(DOMAIN_NULLIFIER, ACCEPT_WITH_CAP_TAG, job_id, worker_secret);
constrain_instance(spent_nullifier);
constrain_instance(job_id);
constrain_instance(worker_pub_x);
constrain_instance(worker_pub_y);
constrain_instance(capability_id);
```

The capability requirement is checked host-side: the instruction phase requires a child call to
`Identity::VerifyCapabilityV1 (0x06)` and compares `capability_id` with the job's
`required_capability_id`. The child verifies the capability on-chain; the ZK proof does not
prove the predicate.

### Benefits

1. **Worker privacy**: Employer learns only "worker has required capability", not who they are
2. **Skill filtering**: Jobs can require specific qualifications without discrimination
3. **DAG composition**: Multiple credential paths allow flexible qualification requirements
4. **Revocation**: If capability is revoked (credential expires), job acceptance fails

## Cross-Contract Child Calls

Labor Market uses cross-contract child calls to delegate authorization, verification, and payment to specialized contracts. For the complete cross-contract call map and mechanism, see [Composability](composability.md).

### Identity Verification (0x0d → 0x06)

`AcceptJobWithCapabilityV1` requires a child call to `Identity::VerifyCapabilityV1 (0x06)`. The Identity contract verifies on-chain that the worker's capability exists and has not been revoked. This is the capability check: the ZK proof does not prove the predicate; the child call verifies the capability's on-chain state, and the parent compares the child's `capability_id` with the job's required capability.

### Attestation Verification (0x02, 0x03 → 0x04)

`SubmitDeliverableV1` and `SubmitGitDeliverableV1` require a child call to `Attestation::VerifyClaimV1 (0x04)`. The Attestation contract checks `evidence_commitment == attestation.claim_data[0]` — proving the worker's deliverable matches the employer's pre-committed expectation.

### DAO Dispute Escalation (0x05, 0x0b → 0x07)

`DisputeV1` and `InitiateDisputeV1` require a child call to `DAO-Escrow::ProposeClaimV1 (0x07)`. This creates a governance proposal so DAO members can vote on the dispute outcome (release payment, refund, or split).

### Money Transfer (multiple → 0x04)

`CreateJobV1`, `ConfirmDeliveryV1`, `RefundV1`, `CancelV1`, `CreateJobWithCapabilityV1`, `CreateJobWithMilestonesV1`, `ConfirmMilestoneV1`, and `CreateJobWithMilestonesAndCapabilityV1` all require a child call to `promissory_note::TransferV1 (0x04)` for payment escrow and release.

## See Also
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis


- [Composability](composability.md) — child call mechanism and full call map
- [Recruitment Pipeline Case Study](recruitment_pipeline.md) — end-to-end walkthrough of all four contracts
- [DAO-Escrow Contract](dao_escrow.md) — dispute resolution destination
- [Attestation Contract](attestation.md) — deliverable verification destination
- [Labor Market Contract README](../../../src/contract/labor_market/README.md)
