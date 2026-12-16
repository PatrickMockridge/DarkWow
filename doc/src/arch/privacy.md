# Privacy Model

This document defines DarkWow's privacy architecture. It SHALL be read in
conjunction with the [Type System](type-system.md), [Contract WASM Type
System](contract-wasm-type-system.md), and [O-Cap](ocap.md) specifications.

## 0. Aspiration — Full Privacy

The ideal is that no observer learns anything about a transaction beyond "a
valid state transition occurred." The resource identity, the amount, the
participants — all stay within the ZK witness. The chain sees only a nullifier
(to prevent double-spend) and a Merkle root (to anchor the inclusion proof).

## 1. The Extra Dimension

Full privacy requires Merkle inclusion proofs. The resource identity cannot be
exposed as a ZK circuit public input (that would tell the observer WHICH
resource was spent). The ZK circuit proves "I own a resource in this Merkle
tree" and exposes only the Merkle root. The entrypoint verifies that the root
is a known historical root.

This adds a dimension of constraint:

- A Merkle tree must be initialized and persisted across block commits
- Every state transition must call `merkle_add` to grow the tree
- A roots database must store every historical root for lookup
- The ZK circuit must constrain `merkle_root(leaf_pos, path, resource_id)`
- The encoding format between contract-side tree serialization and host-side
  deserialization in `merkle_add` must be byte-identical

## 2. Two Privacy Levels

DarkWow defines two privacy levels. The distinction is about whether resource
identity is visible to observers.

### L1 — Full Privacy (Merkle Inclusion Proofs)

Resource IDs are in the ZK witness. The ZK circuit proves Merkle inclusion
against a known root. An observer sees a nullifier and a Merkle root —
not which resource was operated on, not by whom, not how much.

**No field of the object is published; one generic tag is.** Until 2026-10-21 `box::Take` carried
`contents_commit` on the wire because `escrow::ClaimV1` read it. That field is retired: `Take`
publishes `box_tag = poseidon(4, box_id, contents_commit)`, a one-way function of the object,
constrained in `take.zk`; neither the id nor the contents reaches the wire, and the parent derives
the same tag from its own record. `scripts/check-l1-wire-conformance.sh` now prints
`PASS: 0 declared wire leak(s) in promissory_note, box, purse; none new, none stale`.

So the honest form of the L1 claim is: **resource identity is in the witness, and every field that
leaves it is declared with the verifier that reads it** — a property the gate checks in both
directions, since a declared entry that stops appearing fails as stale. `OBL-C145` closed on that
reading, and `OBL-C184` closes with the tag. The tag is a **pseudonym, not a secrecy proof**: a
consumer whose preimages are derivable from public data (escrow derives both from its public create
params) has a computable tag, so the link remains visible to an observer who computes it. What the
tag removes is the app's literal preimage commitment.

L1 is required for **transferable objects-as-capabilities** — resources that
change hands between parties (commitments, boxes, purses). Exposing the resource ID
would leak social-graph information. The Merkle root closes this leak.

L1 contracts: PromissoryNote, Box, Purse.

### L2 — Instance Privacy (ZK Public Inputs)

Resource IDs are ZK circuit public inputs. An observer can see WHICH resource
is being operated on — but not how much, by whom, or to whom. Direct KV lookup
replaces Merkle inclusion proof.

L2 is the correct level for **static records** — resources that don't change
hands (identity credentials, attestations, oracle values, multisig groups).
The resource identity IS the public fact. There is no social-graph leak
because there is no transfer.

L2 contracts: Identity, Attestation, Oracle, Multisig.

### The Design Rule

**L1 for transferable o-caps, L2 for static records.** This is not a hierarchy
of quality. L2 is not "worse" than L1 — it is the correct engineering decision
for the contract's domain. Adding Merkle inclusion proofs to a static record
adds constraint without adding privacy benefit.

### 2.4 The L1/L2 Fungibility Gradient

The privacy level a contract requires follows directly from its fungibility.
Fungibility is not binary — it is a gradient, and the L1/L2 distinction maps
onto it formally.

**The gradient.** A contract's position on the gradient is determined by
whether the observer's knowledge of "which instance" is equivalent to
knowledge of "which object." When they are the same, L2 suffices. When they
differ, L1 is required.

| Contract | Level | Instances | Objects per Instance | Anonymity Model | Fungibility |
|----------|-------|-----------|---------------------|----------------|-------------|
| Promissory Note | L1 | 1 genesis | Unlimited commitments | Shared tree, commitments indistinguishable by type or owner | Fully fungible — every commitment looks like every other commitment |
| Purse | L1 | 1 genesis | Unlimited purses | Shared tree, balance hidden in Pedersen commitment | Fungible value — observer sees "a purse was used," not which purse or how much |
| Box | L1 | 1 genesis | Unlimited boxes | Shared tree, contents hidden in Poseidon commitment | Semi-fungible — observer sees "a box was used," not which box or what it holds |
| DAO Escrow | L2 | Many (per-DAO) | 1 DAO state | Per-instance sled KV, known as "the DAO" | Non-fungible — each DAO IS a distinct instance with its own rules |
| Identity | L2 | Many (per-identity) | 1 credential set | Per-instance, ZK selective disclosure | Non-fungible, zero identity leak — the instance does not reveal the person |

**The genesis singleton rule.** L1 contracts deployed at genesis (PromissoryNote,
Box, Purse) have exactly one instance. Every user of that contract type uses the
same Merkle tree. The anonymity set is the set of all objects of that type —
every box in the one box tree, every purse in the one purse tree. An observer
knows the contract type but cannot distinguish objects within it. This is the
structural guarantee that prevents L1 from collapsing to degenerate N=1.

**That last sentence is a premise, not a consequence, and it depends on the wire.**
"An observer … cannot distinguish objects within it" holds only if the *transcript* an
operation leaves behind does not determine which object it touched — and until 2026-09-26
Box's and Purse's call data carried `box_id`/`purse_id`, the nonces and the balances in
plaintext, which the transaction hash commits to byte-for-byte. `Combinatorial/StateSpace.lean`
now states the premise (`DeterminesObject`) and computes the consequence: `anonymitySet` is 1
for a wire that publishes the id (`the_publishing_wire_collapses_the_anonymity_set`) and 3 for
one whose observation does not depend on the object (`the_note_wire_keeps_the_anonymity_set`).
Where the premise fails, N is 1 and `Combinatorial.Transitions.l1TrajectoryCount N K`'s `N ^ K` is `1 ^ K = 1` — the
L2 singleton count, which is the sense in which L1 collapses (the comparison theorem is `Combinatorial.ComplexityJump.l1_exceeds_l2`). `OBL-C145` is the register row,
and `scripts/check-l1-wire-conformance.sh` prints what remains rather than this sentence counting
it — `PASS: 0 declared wire leak(s) in promissory_note, box, purse; none new, none stale` after
`box`/`Take`'s `contents_commit` was replaced by the one-way `box_tag` (`OBL-C184`). The gate's
declaration list is empty, and a new entry would fail until it were declared again. (This said "10
declared slots across Box and Purse" until 2026-10-12 (`F-347`) and one slot until 2026-10-21; the
gate's own line is the citation.)

**Why DAOs are L2.** A DAO contract deployed at L1 would force every DAO into
the same template — one Merkle tree, one anonymity set, one state machine. This
is architecturally wrong: DAOs differ in governance rules, membership criteria,
treasury structure, and proposal mechanics. Forcing homogeneity eliminates the
very property that makes a DAO useful. L2 says: deploy your own instance. The
anonymity set is unnecessary because the DAO's existence as "the DAO" is public
knowledge — the privacy is in who votes, how much they hold, and what they
propose, all of which stay in the ZK witness.

**Why Identity is L2.** An identity credential is non-fungible by definition.
It represents a specific set of attributes bound to a specific holder. The
instance IS the identity. But unlike a DAO, the instance does not reveal the
person — "credential #8472 voted" reveals nothing about who holds it.
Selective disclosure in the ZK circuit controls what attributes are revealed
and to whom. The privacy boundary is at the person→credential mapping, not at
the credential→attribute mapping.

**The formal criterion.** A contract SHALL use L1 iff it is deployed as a
genesis singleton AND its objects are fungible within the type. A contract
SHALL use L2 iff it is deployed per-instance OR its objects are inherently
non-fungible (each instance IS the object). The choice is not about "more
privacy" vs "less privacy" — it is about matching the privacy boundary to
the fungibility boundary. Adding Merkle inclusion proofs to a non-fungible
object adds constraint without adding privacy. Skipping Merkle inclusion for
a fungible object leaks which object was consumed.

## 3. The Hardness Ceiling

L1 is not a fixed target. As contracts grow in complexity, the extra dimension
of Merkle inclusion interacts multiplicatively with every other constraint. The
ceiling is discovered empirically: a contract that composes cleanly at L2 may
surface type fractures at L1. The infrastructure improves. The ceiling rises.

## 4. Failure Modes of L1

The extra dimension of constraint produces a characteristic failure pattern:
**nebulous errors with simple root causes.**

Example: PromissoryNote's heavyweight test failed with `ContractError(Internal)`
from `merkle_add`. All 18 error sites returned the same non-descriptive code.
After fixing error propagation (18 distinct codes), the error resolved to
`ContractError(DbGetEmpty)` — the Merkle tree data was never written.

Root cause: `init_contract` initialized Merkle trees inside a `match db_lookup()`
guard. If the handle already existed, all tree initialization was skipped. The
fix was two lines — move the tree init outside the guard.

The pattern:
1. L1 contract fails with a non-descriptive error
2. The error hides behind a generic catch-all
3. Proper error propagation reveals the true failure
4. The root cause is simple — a guard condition, a missing init
5. The fix is trivial — but finding it required self-describing errors

**Lesson**: Error propagation is not optional at L1. Every failure site in a
host function that serves L1 contracts MUST return a distinct error code.

## 5. Architectural Principles — Composition, Encode/Decode, Type System

The following principles govern every ZK circuit ↔ Rust contract boundary.
They emerged from the July 2026 HAZOP analysis of Box and Purse L1 circuits
and apply to every contract that uses domain-separated ZK proofs.

### 5.1 The Metadata-Circuit Boundary as ρ-Calculus Quote/Eval

Every `constrain_instance(X)` in a circuit IS a ρ-calculus quote: the circuit
serializes `X` as a public input. The host verifier reads this public input
and compares it against the metadata function's return value. This comparison
IS the ρ-calculus eval: `decode(encode(X)) == X`.

The metadata function MUST produce byte-identical values for every public
input position. When the circuit computes `X = poseidon_hash(domain, inputs...)`,
the metadata function must produce the SAME `X`. A mismatch in any of: input
count, input order, or domain constant value produces a verification failure.

**Witness-only inputs**: Values that depend on witness-only data (`owner_secret`,
`balance_blind`) cannot be computed by the metadata function. These MUST pass
through the params struct — the caller pre-computes, the circuit constrains
via `constrain_equal_base(circuit_value, params_value)` then
`constrain_instance(params_value)`, and the metadata echoes `params.value`.

**Available inputs**: Values computable from available data (`tx_binding` from
`tx_commitment + tx_nonce`) can be recomputed by the metadata function — but
MUST use the same domain constants as the circuit.

**Derivation constraint rule**: Every `constrain_instance(X)` MUST be preceded
by a visible derivation `X = f(witnesses)` in the circuit body. A
`constrain_instance` of a bare witness with no derivation constraint is a
free witness — the prover can set it to any value that passes the entrypoint
check. See `safety.md` RC2 — *a witness the circuit does not bind*; this is an
Orchard-class vulnerability. The
derivation may be direct (`constrain_equal_base` against a circuit-computed
value) or indirect (`X` is also used as input to another constrained value).

### 5.2 Domain-Separated Poseidon as Type Restoration

Per [type-system.md §2](type-system.md): `poseidon_hash` is a type erasure
boundary. Typed inputs (`Nullifier`, `Commitment`, `AssetId`) all produce the
same output type (`pallas::Base`). Without domain separation,
`poseidon_hash(secret, commitment)` and `poseidon_hash(secret, box_id)` produce
indistinguishable outputs — the type distinction is lost at the hash boundary.

Domain constants (`witness_base(N)`) prepended to every hash call restore
type distinctions. `poseidon_hash(DOMAIN_NULLIFIER, ...)` produces a
behaviorally distinct output from `poseidon_hash(DOMAIN_COIN_COMMIT, ...)`.
The domain constant IS the type tag — it proves "this hash was computed for
purpose X, not purpose Y."

The domain constant vocabulary (10 values, cross-circuit; `src/sdk/src/crypto/constants.rs:55-69`):

| Constant | Purpose |
|---|---|
| `witness_base(1)` | Nullifier |
| `witness_base(2)` | Token commitment |
| `witness_base(3)` | Transaction binding |
| `witness_base(4)` | Commitment commitment |
| `witness_base(5)` | Merkle leaf |
| `witness_base(6)` | User data encryption |
| `witness_base(7)` | Signature secret |
| `witness_base(8)` | Key derivation |
| `witness_base(9)` | Capability ID |
| `witness_base(10)` | Attribute |

This table said "7 values" and folded key derivation into `witness_base(7)` until 2026-10-12
(`F-348`); the constants are ten.

Every `poseidon_hash` call in every circuit MUST prepend the appropriate
domain constant as its first argument. Every Rust-side computation of the
same value MUST include the same domain constant.

### 5.3 The Circuit-Harness-Metadata Triad

Three components must agree on every `constrain_instance` value:
1. **Circuit** (`.zk`): constrains derivation and order, publishes as instances
2. **Harness** (Rust test): provides public inputs matching circuit instances
3. **Metadata** (contract entrypoint): returns same values to host verifier

A mismatch at any vertex of this triangle is a protocol violation. The
harness IS the specification of what the metadata function must return —
if harness and metadata differ, one is wrong relative to the circuit.

### 5.4 Encode/Decode at Every Boundary

Per [contract-wasm-type-system.md §3.1](contract-wasm-type-system.md): three
encoding boundaries exist in every contract. The metadata-circ circuit boundary
adds a fourth: the public input vector.

| Boundary | Invariant |
|---|---|
| External → exec | `Params::decode(encode(params)) == params` |
| Exec → apply | `Update::decode(update_data) == update` |
| Sled state | `Value::decode(db_get(key)) == value` |
| Circuit → metadata | `metadata[i] == proof_instance[i]` for all i |

The fourth boundary is the one the HAZOP found broken. The circuit's
`constrain_instance` order MUST match the metadata function's
`zk_inputs.push()` order, position for position. The proof's instance
column MUST match byte-for-byte.

### 5.5 The Consume+Create Model — Objects as State-Transition Chains

In L2, Box and Purse were persistent mutable containers. A Box came into
existence once and remained — you could Put into the same box_id repeatedly.
A Purse was a persistent balance account — you could Deposit and Withdraw
against the same purse_id forever. The object was a record with mutable state.

In L1, the object itself follows the revoke/issue + nullifier pattern. Every
operation consumes the old state and creates a new one. The "object" doesn't
persist — it's a chain of state transitions linked by a resource ID in the
ZK witness. This is the same model as PromissoryNote's commitments: a commitment is
created (minted), spent (burned with nullifier). The commitment doesn't persist —
it gets consumed and a new commitment is created.

**Box — the capability to delegate.** Each Put nullifies the previous box
state and appends a new state leaf to the Merkle tree. Each Take nullifies
the current state. The box_id binds transitions together in the witness
but is never a public input. An observer sees only nullifiers and Merkle
roots — not which box, not by whom, not what's inside.

**Purse — the capability to hold fungible value.** Each Deposit nullifies
the old balance state and creates a new one with balance += amount. Each
Withdraw nullifies and creates with balance -= amount. Balance proves
Merkle inclusion without consumption (read-only). The balance amount is
hidden in a Pedersen commitment; conservation is proven via additive
homomorphism in the circuit.

**The structural pattern.** Every transferable o-cap at L1 follows the same
four-component architecture:

1. **Circuit** constrains cryptographic relationships. Every public input is
   a caller-provided witness — the circuit computes a value, constrains it
   equal to the witness via `constrain_equal_base`, then publishes the witness
   via `constrain_instance`.

2. **Params** carry every value needed by both circuit and metadata. Each
   `constrain_instance` position maps to a field in the params struct.

3. **Metadata** echoes params fields directly — no computation, no domain
   constants, no poseidon_hash, no field arithmetic. Pure echo.

4. **Exec** validates against chain state (nullifier unspent). **Apply**
   writes state (merkle_add, db_set nullifier). No cryptographic computation
   in either handler — the circuit already proved everything.

**Structural rule**: Every value that represents a state transition output
(new leaf, new commitment, new balance) MUST be constrained in the circuit.
The circuit constrains both the consumed state (Merkle inclusion) and the
produced state (leaf formula). The apply handler uses only circuit-constrained
values — never independently-computed ones. If a Put operation creates a new
box leaf, the circuit MUST compute the new leaf formula and constrain it equal
to the caller-provided value. An unconstrained output value is a griefing
vector: the attacker can insert an arbitrary leaf that doesn't match the
expected formula, making the resource permanently un-consumable.

### 5.6 L1 Design Rule

**L1 for transferable o-caps, L2 for static records.** This is not a
hierarchy of quality. L1 requires Merkle inclusion proofs, nullifier
tracking, and the consume+create model at every state transition. L2
uses direct KV lookup with resource IDs as public inputs. The choice
is determined by whether the resource changes hands between parties.

## 6. Universal Theorem — Halo2 L1 Contract Complexity Limits

**Theorem (Halo2 L1 Complexity)**. Let C be a Halo2-based smart contract with
circuit size k, total constrain_instance calls P, total witness values W,
state-transition operations O, and Merkle tree depth D. Let C operate on N
concurrent anonymous objects. Then:

**1. Combinatorial Asymmetry.** The valid state trajectory count for K
sequential L1 operations is T(C, N, K) = N^K. In the L2 (singleton) model,
T(C, K) = 1. The anonymity set creates an exponential branching factor that
L2 does not possess — this is the structural cost of L1 privacy.

**2. Safe L1 Condition.** C admits a practical pure-L1 deployment iff:
```
P ≤ P_CEILING × O  ∧  W ≤ W_CEILING × O  ∧  O ≤ O_CEILING
∧  N ≤ scan_rate × block_interval
```
where the ceiling constants are derived from the Halo2 circuit architecture
(P_CEILING = 9, W_CEILING = 13, O_CEILING = 3), and the anonymity budget is
bounded by the wallet scan constraint (~120,000 objects for mobile clients
at 120s block intervals).

**3. O-Cap Composition.** For any two L1 contracts A, B composing via o-caps
(disjoint Merkle trees, independent nullifier sets, wallet-mediated delegation):
```
T(A ∘ B) = T(A) + T(B)          (additive — each budget independent)
```
Without o-caps (shared mutable state):
```
T(A × B) = T(A) × T(B)          (multiplicative — budgets merge, privacy collapses)
```
The additive property is the architectural guarantee that prevents
cross-contract combinatorial explosion.

**Correction (2026-09-20).** The two displayed equations above are **not** mechanized, and the
second reading of the first one is false. `CompositionBounds.ocap_additive_composition` restates the
two per-contract count functions in closed form and adds them — no operation composing two contracts
appears anywhere in the tree, so `T(A ∘ B) = T(A) + T(B)` is stipulated rather than derived. What is
actually true, and now proved in `Combinatorial/Combinations.lean`:

* **containment is additive.** The *size* of one composed capability is bounded by the sum of its
  parts, because barbs compose by union:
  `card_biUnion_le_sum : |⋃_{c∈S} B c| ≤ Σ_{c∈S} |B c|`. This bounds blast radius, and it is the
  real additive law.
* **the combination count is a product.** The number of distinct operation combinations across C
  contracts is `∏(nᵢ + 1) − 1`, and it remains a product under o-cap isolation, because a
  transaction touching several contracts picks one operation per contract *simultaneously*. For the
  31 manifest-bearing contracts in the tree that is `503 339 556 335 615 999 999 999`
  combinations against a `Σ nᵢ = 165` additive reading. (The Lean theorem
  `contractOps_combinationCount` was proved by `norm_num` over an earlier 166-circuit list
  and states `615 192 791 076 863 999 999 999`; the tree now holds 165 circuits across the
  31 manifests. Re-derive before quoting either figure.)

Isolating contract *state* does not divide the number of ways to combine contracts, so there is no
"cross-contract combinatorial explosion" that o-caps prevent in the count. What o-caps prevent is
state merging (§ below), and the reason the type system is needed at all is precisely that the
combination space is exponential and cannot be enumerated.

**4. Ceiling Derivation.** The constants are not empirical — they are
structural consequences of three constraints:
- **Halo2 circuit**: k ≤ 15 for WASM linear memory; instance columns are
  ~1/7 of total columns, yielding ~9 constrain_instance cells per operation at
  k=13 with 1% density.
- **Merkle tree**: D=32 (Orchard standard); each inclusion proof costs 34
  witness values and 1 public input. The merkle_path dominates witness count
  at 3+ operations.
- **Wallet scan**: mobile wallets scan ~1000 objects/sec; at 120s block
  intervals the ceiling is ~120,000 concurrent objects before users cannot
  find their own objects between blocks.

**5. Classification Triaged.** Contracts exceeding all three ceilings
classify as *architecturally invalid* for pure L1 — increasing circuit size
k does not reduce P, W, or O. The problem is structural, not
circuit-size-related. The triage (safe / scrutiny / exceeds) is proved
correct in the formal verification.

The complete L1 type system specification — including N^K state space
formalization, trajectory identification, barb ordering, additive composition,
and nominal L1 domain types — is at [contract-wasm-type-system.md Part C](contract-wasm-type-system.md).

The formal statement and mechanized proof are in:
`proofs/lean/src/DarkFi/Combinatorial/GeneralTheorem.lean`
(theorem `safe_l1_classification_sound`, theorem `exceeds_is_terminal`), and the
combinatorial-asymmetry arithmetic is `Combinatorial.ComplexityJump.l1_exceeds_l2` (with the count definitions in `Combinatorial.Transitions`).
The ceiling derivation is in `CeilingDerivation.lean`.
The ceilings, their derivation, and the empirical bounds are in `safety.md`'s *L1 combinatorial
bound*.

**Correction (2026-09-20).** This list also included `l1_combinatorial_asymmetry`, which was
`l1_exceeds_l2` with two decoration parameters (`(c : Halo2L1Contract) (hL1 : isL1 c)`) that
appeared in neither its conclusion nor its proof. It is deleted; `l1_exceeds_l2` is the theorem
and the L1-ness of a contract is not connected to the arithmetic anywhere in the tree.

**Correction (2026-09-20).** This list included `ocap_preserves_safety`, which was
`… : True := by trivial` with all four of its parameters unused. It has been deleted.
What *is* mechanized about o-cap composition is the *multiplicative* half —
`CompositionBounds.unconstrained_composition_explosion` — plus the barb-union coverage proofs in
`Capability/Composition.lean`, which are what make composition additive. There is no theorem in the
tree stating that composing two `safeL1` contracts keeps them `safeL1`.
