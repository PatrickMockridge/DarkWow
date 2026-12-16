# Promissory Note: Private Bearer Instruments

## "Good Money Drives Out Bad" — Gresham's Law Reversed

In the late 18th century, Britain's Industrial Revolution had a problem.
The Royal Mint had effectively stopped minting copper coinage — the small
change that factories needed to pay workers and merchants needed to make
change. The state had failed to provide money.

Private enterprise filled the gap. Merchants, factories, and mines began
issuing their own tokens — **Conder tokens**, named after the numismatist
James Conder who catalogued them. These were bearer instruments: whoever
physically held the token could present it to the issuer for redemption
in gold, silver, or Bank of England notes. At their peak, millions of
privately-issued tokens circulated alongside (and often in preference to)
official coinage. They were typically better-made, harder to counterfeit,
and — critically — **actually redeemable**.

In *Good Money*, economic historian George Selgin documents how these
Birmingham button makers, steam engine manufacturers, and copper mines
built a private monetary system more reliable than the state's. The
tokens worked because they embodied a promise: **the issuer's commitment
to redeem on demand, carried by the token itself**. The token WAS the
proof of the promise. Whoever held it held the capability to redeem.

DarkWow's Promissory Note contract is the cryptographic realization of
this same principle — returning to the very roots of tokenization in a
radically new and futuristic way. A commitment *is* a promissory note. Holding
it *is* the capability to redeem. The issuer's commitment propagates
through every transfer until redemption closes the loop.

## The Problem: ERC-20 Privacy Was Intractable

Privacy-preserving blockchain systems face a fundamental tension: how do
you replicate ERC-20 multi-token functionality — minting, transferring,
redeeming — without the transparent state that makes ERC-20 possible?

In a transparent system, the answers are trivial. The contract stores
`balances[address]`, an `onlyOwner` modifier guards `mint()`, and every
observer can verify conservation. In a private system, balances are
hidden, owners are hidden, values are hidden, and token types are hidden.

Three problems were previously considered intractable:

1. **Authorization without access control.** In Solidity, `onlyOwner`
   prevents unauthorized minting. In a private system, how do you prove
   you're authorized without revealing your identity? The answer cannot
   be an ACL — that would destroy privacy by construction.

2. **Value conservation without visible values.** An observer must be
   able to verify that total input value equals total output value per
   token type, without knowing any of the values or which token type is
   being transferred.

3. **Lifecycle closure without linkability.** When a commitment is redeemed
   (e.g., a stablecoin for collateral, a wrapped token for the native
   asset), the system must record that redemption happened — but without
   linking the redemption to the original mint, which would deanonymize
   the entire chain of custody.

Promissory Note solves all three. The key that makes it possible is
**redemption capability** — and a circuit that can prove a receipt's `value`
is zero without revealing it.

## The Breakthrough: Capability, Not Access Control

The fundamental difference from upstream smart contract platforms (Ethereum,
Solana, etc.) is philosophical and mathematical:

| | Upstream (Solidity/ERC-20) | DarkWow Promissory Note |
|---|---|---|
| Mint authorization | `onlyOwner` modifier on `mint()` | ZK proof of backing secret possession |
| Transfer authorization | `msg.sender == from` check | Nullifier proof (possession of spend secret) |
| Value conservation | Visible arithmetic on `uint256` | Pedersen additive homomorphism per token_commit group |
| Redemption proof | `emit Redeem(address, amount)` event | Zero-value receipt commitment (ZK-constrained) |
| Identity model | Address-based (Ethereum account) | Capability-based (nullifier secret) |

Minting a promissory note is NOT authorized by access control. It is a
**proven property of the issuer**. The backing capability proof —
`token_auth_parent = poseidon_hash(mint_secret)` — is embedded in the
`asset_id` at creation time. Every IssueV1 proves knowledge of the same
`mint_secret` against this stored commitment. The proof survives in the
chain of custody through every transfer until RedeemV1 closes the loop.

This inverts the ERC-20 model. Instead of "I am the owner, therefore I
can mint," it says: "I can produce this proof, therefore I am the issuer."
Ownership is not a database entry. It is a cryptographic capability.

## What Promissory Note Does and Does Not Do

### What PN Does

Promissory Note is **currency plumbing**. It provides the bearer instrument
primitives — mint, burn, transfer, and redeem — with full ZK privacy:

| Primitive | Opcode | What It Does |
|---|---|---|
| RegisterTypeV1 | `0x00` | Create a new token type with a backing capability commitment |
| RedeemV1 | `0x01` | Close the lifecycle: burn a commitment, issue a zero-value receipt |
| IssueV1 | `0x02` | Mint commitments of a token type — proves knowledge of the backing secret |
| RevokeV1 | `0x03` | Destroy commitments, publish nullifiers |
| TransferV1 | `0x04` | Atomic burn + blind output — private transfer between parties |
| OtcSwapV1 | `0x05` | Atomic peer-to-peer exchange |

Every primitive is ZK-proven. Value conservation via Pedersen homomorphism.
Nullifiers break linkability. AEAD notes for recipient discovery. Spend hooks
for cross-contract composition.

### What PN Does Not Do

PN deliberately omits logic that belongs in the **issuer contract** — the
contract that controls a specific token type via its mint secret:

- **No supply cap.** IssueV1 has no `max_supply`. The mint secret is the only
  gate. If it leaks, unlimited minting occurs. The issuer contract must protect
  the secret and enforce its own supply invariants via spend_hook.
- **No collateralization enforcement.** PN cannot verify whether an issuer
  holds reserves. A token with zero backing is indistinguishable on-chain
  from a fully-backed one. Collateralization is the issuer contract's job.
- **No price oracle.** Token prices are market-driven via OTC swaps. PN has
  no concept of market value or exchange rates.
- **No mandatory redemption.** RedeemV1 exists and works, but PN does not
  require any token type to implement a redemption path. The issuer contract
  decides if and how redemption works.
- **On-chain commitment count only.** PN tracks a per-token commitment count under `total_supply || asset_id` in the `info` tree (initialized to 1 by `RegisterType` and incremented by `Issue`; not decremented by burns or redeems). It does not track value supply; outstanding value must still be computed off-chain or by the issuer.

Caveat emptor means: understand where PN's responsibility ends and the issuer
contract's begins. PN gives you the primitives. The guarantees — collateral,
supply caps, redemption — are YOUR responsibility.

### Issuer Contract Responsibility

DarkWow ships with two issuer contracts that demonstrate this separation
correctly, covering both ends of the trust-model spectrum:

**Bridge: Cryptographic Self-Custody**

The [bridge](bridge.md) wraps external chain assets (ETH, XMR, ZEC, DAI, LTC)
as promissory notes. The user holds the secret that authorizes redemption —
the bridge cannot block or forge a withdrawal.

| PN Limitation | How the Bridge Handles It |
|---|---|
| Supply cap | 1:1 backing by external chain deposits |
| Redemption | User self-signs ZK withdrawal proof — cryptographic self-custody |
| Trust | Relayer is optional — user can run their own |
| Failure modes | Limited — user owns redemption keys; worst case is delay, not loss |
| Governance | 1:1 backing is structural (external proof + anti-double-claim); ecosystem governed by `dao_escrow` |

**Stablecoin: a design record, not a live issuer**

The [stablecoin](stablecoin.md) was designed as USDx issuance over on-chain
collateral, but its custody-dependent arms are **refused** with
`CustodyModelUnavailable` before any state read: `OpenPositionV1` (0x01),
`AddCollateralV1` (0x02), `MintStableV1` (0x04), `LiquidateV1` (0x06) and
`RedeemStableV1` (0x0A). The contract does not custody collateral — a PN
deposit's recipient is not parent-checkable — so the lifecycle below is the
design target, not a capability you can call (register `OBL-C92`, `OBL-C273`;
`decisions.md` `OBL-C272`).

| PN Limitation | Stablecoin design target |
|---|---|
| Collateralization | On-chain CDP over-collateralization with liquidation |
| Supply cap | Bounded by collateral deposits |
| Redemption | `RedeemV1`, closing the bearer-instrument lifecycle |
| Governance | On-chain audit: `total_collateral >= outstanding` |

If you're building an issuer contract, the usable reference today is PN's own
transfer/redeem/revoke path (set `spend_hook` on outputs so burns route through
your contract, and track supply on-chain). Do not treat the stablecoin's
minting or redemption arms as a working example until the custody primitive
exists.

For a full adversarial analysis of how these properties interact with Bearer
Bond coverage reports and composability risk, see
[Caveat Emptor: Pricing, Coverage & Adversarial Analysis](../arch/economics-caveat-emptor.md).


## The Lifecycle

```
RegisterTypeV1 → IssueV1 → TransferV1 (xN) → RedeemV1 → receipt
   0x00         0x02        0x04             0x01
```

A promissory note is a **promise from the issuer** to redeem on demand.
The commitment IS both the proof of the promise AND the capability to redeem.
The lifecycle has three phases:

**Opening (0x00):** RegisterTypeV1 creates a new token type. The issuer
commits to their backing capability — `token_auth_parent = H(mint_secret)`.
A promise is made, recorded immutably in the token registry.

**Circulation (0x02–0x05):** IssueV1 creates commitments of the token type (with
backing proof). TransferV1 moves them between parties (atomic burn+mint
with nullifier link-breaking). RevokeV1 destroys commitments. OtcSwapV1 enables
atomic peer-to-peer exchange. The asset_id — and therefore the issuer's
original commitment — propagates through every transfer.

**Closure (0x01):** RedeemV1 destroys the monetary value and creates a
zero-value receipt commitment. The promise is honored. The receipt is permanent,
verifiable, and non-transferable — cryptographic proof that redemption
occurred with the issuer.

## Bearer Instrument Model

A promissory note is a written promise to pay a specified sum to a
specified person or to bearer. In this contract:

- **The commitment** is the note. `Commitment = H(owner_pub, value, asset_id, spend_hook, user_data, blind)`
- **The nullifier secret** is possession. `Nullifier = H(secret, commitment)`
- **To transfer**: burn the old note (exercising the capability to destroy it)
  and issue a new note to the bearer (the recipient's public key).
- **To redeem**: present the commitment to the issuer contract via RedeemV1. The
  monetary value is destroyed, and a receipt commitment — proof of redemption —
  is issued in its place.

The contract tracks what it needs to prevent double-spending (nullifiers) and
prove existence (Merkle roots). It does NOT track who owns what, what the values
are, or which tokens are being moved. Those are private by construction.

## Contract Functions

| Function | Opcode | Lifecycle Phase |
|----------|--------|-----------------|
| RegisterTypeV1 | `0x00` | A promise is made |
| RedeemV1 | `0x01` | The promise is honored |
| IssueV1 | `0x02` | The promise is exercised (commitments minted) |
| RevokeV1 | `0x03` | Commitments destroyed |
| TransferV1 | `0x04` | Commitments circulate |
| OtcSwapV1 | `0x05` | Commitments exchanged |

### RegisterTypeV1 (`0x00`)

Creates a new token type. This is how stablecoins, wrapped tokens, and other
DeFi assets are born.

**Parameters:**
```rust
struct RegisterTypeParamsV1 {
    commitment: Commitment,       // Initial commitment (first mint)
    value_commit: pallas::Point,  // Pedersen commitment
    asset_id: pallas::Base,       // H(auth_parent, user_data, blind)
    token_auth_parent: pallas::Base, // H(mint_secret) — backing capability
    token_commit: pallas::Base,   // H(asset_id, token_blind)
    spend_hook: pallas::Base,     // Contract ID for cross-contract callback
}
```

**Entrypoint checks:**
- Commitment is unique (not already in commitment set)

**State update:** Adds commitment to commitment set and Merkle tree. Stores
`asset_id → token_auth_parent` in token registry. Updates token registry
Merkle tree.

### RedeemV1 (`0x01`)

Closes the lifecycle: burns the input commitment (destroying monetary value) and
creates a **zero-value receipt commitment** — cryptographic proof that redemption
occurred with the issuer.

RedeemV1 is what makes the bearer instrument model complete. Without it,
IssueV1 opens a promise that can never be formally closed. A RevokeV1 (0x03)
destroys commitments and publishes nullifiers, but a nullifier is a weak receipt —
it proves *some* commitment was spent, not that it was spent *as a redemption with
the issuer.* A bridge operator cannot distinguish "commitments the user transferred
elsewhere" from "commitments the user redeemed with us." The nullifier carries no
semantics.

The receipt commitment is:
- **Verifiable**: anyone can check the receipt exists in the commitment set
- **Semantic**: the receipt says "this specific token type was redeemed"
- **Non-transferable**: `spend_hook = issuer contract` prevents any TransferV1
  on the receipt — it's a permanent, non-circulating record
- **Issuer-visible**: the issuer scans for receipts of their `asset_id` to
  compute their balance sheet entirely from on-chain data

```
Liabilities   = Σ IssueV1 outputs  (asset_id = mine)
Redemptions   = Σ RedeemV1 inputs (asset_id = mine)
Outstanding   = Liabilities - Redemptions
```

The receipt commitment gives the redeemer a verifiable record. The nullifier in
the RedeemV1 input gives the issuer a verifiable record. Both sides of the
double-entry are on-chain.

**Proving a receipt is worth nothing.** DarkWow's zkas circuit language includes
`is_not_equal` (`IsNotEqualBase`, opcode `0x62`) — a boolean logic gate returning 0 when two
field elements are equal and 1 when they differ. **`Redeem_V2` does not use it.** The circuit
proves `value == 0` two ways, and both keep `value` private:

```
# src/contract/promissory_note/proof/redeem.zk
constrain_instance(value);          # value is a public input; metadata publishes 0, redeem_v1 does not check it, and the circuit separately constrains witness value == 0

ZERO = witness_base(0);             # and the circuit enforces value == 0 internally,
constrain_equal_base(value, ZERO);  # against a *witness* zero, so nothing is revealed
```

The witness zero is the point: `constrain_equal_base(value, witness_base(0))` is a constraint
between two private values, so the proof establishes `value == 0` without the verifier learning
anything beyond that. An earlier version of this section named an `is_notequal` gate — a name
that does not exist at that spelling in `src/zkas/opcode.rs` — and showed it as
`zero_check = is_notequal(value, 0); constrain_instance(zero_check)`, a construction this
circuit does not use.

**Parameters:**
```rust
struct RedeemParamsV1 {
    input: Input,    // Commitment being redeemed (standard RevokeV1 input)
    output: Output,  // Receipt commitment (value=0, spend_hook=issuer)
}
```

**Entrypoint checks:**
- Merkle root exists in commitment roots tree (commitment existed)
- Nullifier not already spent (no double-spend)
- Output commitment is unique (receipt is new)
- **No value conservation** — RedeemV1 deliberately breaks the conservation
  invariant. Redemption IS value destruction from the system. The issuer
  fulfills the promise by releasing the underlying asset off-chain; the
  on-chain monetary value is destroyed.

### IssueV1 (`0x02`)

Mints new tokens of an existing type. Proves knowledge of the backing secret
against the stored `token_auth_parent`.

**Parameters:**
```rust
struct IssueParamsV1 {
    commitment: Commitment,          // The newly minted commitment
    value_commit: pallas::Point,     // Pedersen value commitment
    asset_id: pallas::Base,          // Token being minted
    token_registry_root: MerkleNode, // Proves token exists in registry
    issue_public: pallas::Base,      // H(mint_secret) — backing proof (circuit public input is named `mint_public`)
    spend_hook: pallas::Base,        // Contract ID for cross-contract callback
}
```

**Entrypoint checks:**
- Commitment is unique
- Token is registered (`asset_id` exists in token registry)
- `issue_public == stored token_auth_parent` (backing capability match; circuit public input is named `mint_public`)
- `token_registry_root` matches current on-chain registry root

### RevokeV1 (`0x03`)

Destroys commitments. Publishes nullifiers to prevent double-spending.

**Parameters:**
```rust
struct RevokeParamsV1 {
    inputs: Vec<Input>,
}
```

Where each `Input` carries:
```rust
struct Input {
    value_commit: pallas::Point,     // Pedersen (homomorphic)
    token_commit: pallas::Base,      // H(asset_id, asset_id_blind)
    nullifier: Nullifier,            // H(secret, commitment)
    merkle_root: MerkleNode,         // Proves commitment existed at this root
    user_data_enc: pallas::Base,     // H(user_data, user_data_blind)
    spend_hook: pallas::Base,        // Contract ID for cross-contract logic
    signature_public: pallas::Base,  // H(ephemeral_signature_secret)
}
```

**Entrypoint checks:**
- Merkle root exists in commitment roots tree
- Nullifier not already spent (flat nullifier-marker check)

### TransferV1 (`0x04`)

Atomic burn + blind output: consumes input commitments and creates new output commitments
in one transaction. The burn side provides authorization (nullifier proves
ownership); the blind output side creates new capabilities for the recipients.

**Parameters:**
```rust
struct TransferParamsV1 {
    inputs: Vec<Input>,          // Commitments being consumed
    outputs: Vec<Output>,        // Commitments being created
    tx_nonce: pallas::Base,      // chosen by the prover; the trailing public input
}
```

`tx_binding` is **not** a field here. The transaction commitment is a derivation over the call
data, so a binding carried inside the params would be computed from a value that covers it —
`get_metadata` derives `tx_binding = poseidon_hash(DOMAIN_TX_BINDING, tx_commitment, tx_nonce)`
from the commitment the host exposes and the params' `tx_nonce`. `tx_nonce` stays because the
prover chooses it and it does not depend on the commitment (`OBL-C198`).

Where each `Output` carries:
```rust
struct Output {
    value_commit: pallas::Point,   // Pedersen (ZK-constrained)
    token_commit: pallas::Base,    // H(asset_id, asset_id_blind) (ZK-constrained)
    commitment: Commitment,        // New commitment (ZK-constrained)
    note: AeadEncryptedNote,       // Encrypted (value, asset_id, blinds, memo)
    spend_hook: pallas::Base,      // Verified by circuit as public input
}
```

**Privacy model:**
- Nullifiers break the link between consumed commitments and created commitments
- Observers see the burn proofs and blind output proofs, but cannot determine
  which burn corresponds to which output
- Token types and values are hidden behind commitments
- The recipient discovers their commitment by trial-decrypting the AEAD notes

**Entrypoint checks:**
- At least 1 input, at least 1 output
- All Merkle roots exist
- All nullifiers are unspent
- All output commitments are unique
- **Cross-proof value conservation** (see below)

### OtcSwapV1 (`0x05`)

Atomic OTC swap between two parties. Same proof structure as TransferV1 but
enforces exactly 2 inputs and 2 outputs. Each party burns their commitment and
receives the counterparty's commitment as a blind output.

```
Alice burns input[0] → Bob receives output[1]
Bob burns input[1]   → Alice receives output[0]
```

Value conservation is enforced per `token_commit` group, so the swap must
conserve value for each token type independently.

## Cross-Proof Value Conservation

A critical security property: **the entrypoint verifies that the sum of
burned values equals the sum of created values**, per token type.

Without this check, a prover with one valid commitment of value 1 could create a
TransferV1 that burns it and creates a new commitment of value 1,000,000. Both
the RevokeV1 and TransferV1 proofs verify independently — they each only
prove their own commitment is well-formed. The entrypoint must bridge them.

The check uses Pedersen's additive homomorphism:

```
For each token_commit group:
    sum(input value_commits) == sum(output value_commits)
```

Where `sum` is EC point addition. Since `C(v1,b1) + C(v2,b2) = C(v1+v2, b1+b2)`,
the equality holds iff the total input value equals the total output value
for that token type.

This is enforced for TransferV1 and OtcSwapV1. **RedeemV1 deliberately
breaks it** — redemption IS value destruction. The entrypoint does not
enforce value conservation for RedeemV1; it verifies instead that the
receipt commitment has value = 0 (ZK-constrained).

For OtcSwapV1, the token_commit pairing is:
- `inputs[0].token_commit` must equal `outputs[1].token_commit` (Alice→Bob)
- `inputs[1].token_commit` must equal `outputs[0].token_commit` (Bob→Alice)

## Token Model

### Commitment

```
Commitment = poseidon_hash(DOMAIN_COMMITMENT=4, owner_pub, value, asset_id, spend_hook, user_data, commitment_blind)
```

Where `owner_pub = poseidon_hash(DOMAIN_SIGNATURE_SECRET, secret)` — a
field element public key derived via Poseidon hash. This keeps the ZK
circuits on the base field without requiring EC multiplication for key
derivation.

### Value Commitment (Pedersen)

```
value_commit = pedersen_commit(value, value_blind)
             = value * G_value + value_blind * G_rand
```

Pedersen commitments are additively homomorphic:
`C(v1, b1) + C(v2, b2) = C(v1+v2, b1+b2)`.

This property lets the entrypoint enforce value conservation — sum of input
value_commits equals sum of output value_commits — without knowing any
plaintext values.

### Nullifier

```
nullifier = poseidon_hash(DOMAIN_NULLIFIER=1, spend_secret, commitment)
```

Publishing the nullifier proves the spender knows the spend secret without
revealing which commitment was spent. The entrypoint checks the nullifier hasn't
been seen before (flat nullifier-marker tree via `db_contains_key`/`db_mark_spent`; no SMT).

### Token ID

```
asset_id = poseidon_hash(DOMAIN_TOK_COMMIT=2, token_auth_parent, token_user_data, token_blind)
```

`token_auth_parent = poseidon_hash(mint_secret)` is the backing capability
commitment — stored in the token registry when the token is created. IssueV1
proves knowledge of `mint_secret` against this stored value.

Token IDs are hidden from observers. The `token_commit = poseidon_hash(asset_id, token_blind)`
in RevokeV1 and TransferV1 binds commitments to a token type without revealing it.
The entrypoint groups inputs and outputs by `token_commit` to enforce per-token
value conservation — still without knowing the underlying asset_id.

## ZK Circuits

Promissory Note uses 5 ZK circuits:

| Circuit | Namespace | Public Inputs | Purpose |
|---------|-----------|---------------|---------|
| `register_type.zk` | `RegisterTypeV2` | `asset_id`, `token_auth_parent`, `commitment`, `vc_x`, `vc_y`, `spend_hook`, `tx_binding`, `tx_nonce` | Create token type |
| `redeem.zk` | `RedeemV2` | `commitment`, `vc_x`, `vc_y`, `token_commit`, `value`, `spend_hook`, `tx_binding`, `tx_nonce` | Redeem receipt (value=0) |
| `issue.zk` | `IssueV2` | `token_root`, `mint_public`, `commitment`, `vc_x`, `vc_y`, `asset_id`, `spend_hook`, `tx_binding`, `tx_nonce` | Mint with backing proof |
| `revoke.zk` | `RevokeV2` | `nullifier`, `vc_x`, `vc_y`, `token_commit`, `merkle_root`, `user_data_enc`, `spend_hook`, `signature_public`, `tx_binding`, `tx_nonce` | Spend commitments |
| `transfer.zk` | `TransferV2` | `commitment`, `vc_x`, `vc_y`, `token_commit`, `spend_hook`, `tx_binding`, `tx_nonce` | Create output commitments |

**Every circuit ends with the pair `tx_binding`, `tx_nonce`** — the last two `constrain_instance`
calls, in that order, in all five. It is the position the node reads, and there is no per-circuit
index map (`OBL-C198`): a layout that omits it, or places it anywhere but last, describes a public
input vector no verifier will accept.

**Design principles:**
- Value commitments use **Pedersen** (not Poseidon). Pedersen is additively
  homomorphic — the property that makes cross-proof value conservation possible.
- Commitments use **Poseidon** — the standard ZK-friendly hash.
- Public keys are **field elements** (`H(secret)`), not EC points. This avoids
  EC multiplication in circuits where it isn't needed.
- Authorization uses **Poseidon-based public key derivation** where
  `signature_public = poseidon_hash(DOMAIN_SIGNATURE_SECRET, ephemeral_secret)`.
  The ephemeral secret MUST be fresh per transaction (never reuse the wallet
  secret — doing so links all spends to the same on-chain signature_public).
- `token_commit` is ZK-constrained in both RevokeV1 and TransferV1, enabling
  the entrypoint to group by token type for value conservation.
- **RedeemV2 constrains `value` as a public input** — the entrypoint
  verifies it is zero, proving the receipt has no monetary value. The circuit
  *also* enforces `value == 0` internally, against a witness zero
  (`constrain_equal_base(value, witness_base(0))`), so the check does not rest
  on the entrypoint alone.

### RevokeV1 Public Input Layout

```
[nullifier, value_commit_x, value_commit_y, token_commit,
 merkle_root, user_data_enc, spend_hook, signature_public,
 tx_binding, tx_nonce]
```

### TransferV1 Public Input Layout

```
[commitment, value_commit_x, value_commit_y, token_commit, spend_hook,
 tx_binding, tx_nonce]
```

### RedeemV1 Public Input Layout

```
[commitment, value_commit_x, value_commit_y, token_commit, value, spend_hook,
 tx_binding, tx_nonce]
```

`value` is exposed as a public input; the metadata publishes 0, `redeem_v1` does not check it, and the circuit also enforces `value == 0` internally, against a witness zero, so the verifier learns
that value IS zero without learning what value was tested.

The receipt commitment's `spend_hook` is exposed as a public input, enabling
parent contracts to verify it is set to the issuer contract (preventing
transfer of receipt commitments).

### IssueV1 Public Input Layout

```
[token_registry_root, mint_public, commitment, value_commit_x, value_commit_y, asset_id, spend_hook,
 tx_binding, tx_nonce]
```

### RegisterTypeV1 Public Input Layout

```
[asset_id, token_auth_parent, commitment, value_commit_x, value_commit_y, spend_hook,
 tx_binding, tx_nonce]
```

## Capability Lifecycle

Promissory Note follows the [object capability](../arch/ocap.md) model:

```
COMMIT: RegisterTypeV1
  token_auth_parent = H(mint_secret)
  → Stored in registry: asset_id → token_auth_parent
  → "The backing secret exists, I control it"

EXERCISE (issuance): IssueV1
  mint_public = H(mint_secret)
  → Entrypoint checks mint_public == stored token_auth_parent
  → Mints new commitments of this token type

EXERCISE (transfer): TransferV1
  nullifier = H(spend_secret, old_commitment)
  → RevokeV1 proves: "I know secret for a commitment in the tree"
  → TransferV1 proves: "New commitment is well-formed"
  → "I consumed my capability and issued a new one to the recipient"

EXERCISE (redemption): RedeemV1
  nullifier = H(spend_secret, old_commitment)
  → RevokeV1 proves: "I know secret for a commitment in the tree"
  → RedeemV2 proves: "Receipt commitment is well-formed with value=0"
  → "I presented the note for redemption; the promise is honored"
  → Receipt is permanent, non-transferable, verifiable on-chain
```

The capability IS the commitment. Holding a commitment means you can produce a valid
nullifier for it. The nullifier proves you held the capability without
revealing which one — it's a cryptographic receipt of exercise.

## Recipient Verification Flow

When a recipient receives commitments via TransferV1 or OtcSwapV1, they must
discover and verify their commitments:

```
1. Scan transaction outputs
2. For each Output, try AEAD decryption of the note
   with the recipient's secret key
3. If decryption succeeds → "this commitment is for me"
4. Verify commitment:
   expected_commitment = H(recipient_address, decrypted_value,
                     decrypted_asset_id, decrypted_spend_hook,
                     decrypted_user_data, decrypted_commitment_blind)
   assert expected_commitment == output.commitment
5. Verify value commit:
   expected_vc = pedersen_commit(decrypted_value, decrypted_value_blind)
   assert expected_vc == output.value_commit
```

The `verify_received_capability()` function in the client module ([client/mod.rs](../../../src/contract/promissory_note/src/client/mod.rs))
implements this flow.

## Cross-Contract Composition

### Spend Hook

The `spend_hook` field is a `pallas::Base` embedded in every commitment.
When set to a non-zero value (typically a `ContractId`), burning that commitment
triggers a **callback** to the target contract. When zero, no callback fires —
the burn is a plain destruction.

**Callback mechanism:**

1. `revoke_v1()` checks that all inputs share the same `spend_hook`. If they
   differ, it returns `SpendHookMismatch`.
2. If `spend_hook != 0`, PN builds a `RevokeSpendHookPayload` containing the
   caller's ContractId, all nullifiers, token commits, value commits, and
   encrypted user data.
3. PN calls `emit_spend_hook(target_cid, payload)`, which writes the callback
   request to the runtime environment.
4. After `exec()` returns, the blockchain pipeline loads the target contract's
   WASM, creates a Runtime in the same overlay, and calls `__spend_hook`
   followed by `apply()`.
5. If any step fails, the entire overlay is reverted — burn and callback are
   **atomic**.

**RevokeSpendHookPayload:**
```rust
struct RevokeSpendHookPayload {
    caller_contract_id: ContractId,    // PN contract that initiated the burn
    nullifiers: Vec<pallas::Base>,     // nullifiers being published
    token_commits: Vec<pallas::Base>,  // per-input token commitments
    value_commits: Vec<pallas::Point>, // per-input Pedersen value commitments
    user_data_encs: Vec<pallas::Base>, // per-input encrypted user data
}
```

Receiving contracts use `define_contract_with_spend_hook!` to export a
`__spend_hook` WASM function. See [Spend Hooks](../arch/zk/spend_hook.md) for
the full reference.

### User Data

The `user_data` field carries encrypted parameters for the spend hook contract.
It's hidden behind `user_data_enc = H(user_data, user_data_blind)` on-chain.

### Value Commitment Validation

Parent contracts that make child calls to Promissory Note can verify the
transfer amount without seeing plaintext values:

```rust
// In the parent contract's entrypoint:
validate_child_contract_id(&child_call.contract_id, &promissory_note_cid)?;
validate_child_value_commit(&child_call.data, expected_amount, blind_seed)?;
```

`validate_child_value_commit` ([validation.rs](../../../src/contract/promissory_note/src/validation.rs))
recomputes the expected Pedersen commitment from the known plaintext value
and a deterministic blind seed, then checks it matches one of the child
output's `value_commit` fields.

## Child Calls

This is the authoritative contract a parent contract (DEX, escrow, lottery, game room, …) must
satisfy to bundle a Promissory Note child call in its own transaction. It is the child-side
counterpart of [the intermediary guide](promissory_note_intermediaries.md) (parent-side validation).

Every value derived on the prover side SHALL match the value PN's `get_metadata` reconstructs from
the encoded call data — a mismatch is an `InvalidProof` at L2 verification.

### The reusable builder

Child calls SHALL be constructed through the PN client builders in
`dwow_promissory_note_contract::client` — do **not** hand-roll the input/output structs and proof
construction in a parent contract:

| Opcode | Builder | Result |
|---|---|---|
| `TransferV1` (0x04) | `transfer::TransferCallBuilder` (via `PromissoryNoteHarness::transfer`) | `TransferResult { call_data, proofs, nullifier }` |
| `OtcSwapV1` (0x05) | `transfer::TransferCallBuilder` (via `PromissoryNoteHarness::otc_swap`) | `OtcSwapResult { call_data, proofs, nullifier }` |
| `RedeemV1` (0x01) | `redeem::RedeemCallBuilder` (via `PromissoryNoteHarness::redeem`) | `RedeemResult { call_data, proofs, nullifier }` |

`call_data = [opcode] ++ ParamsV1::encode()`. The child `ContractCall` is
`{ contract_id: PROMISSORY_NOTE_CONTRACT_ID, data: call_data }`, bundled under the parent with the
child's `proofs` and the parent's `children_indexes` pointing at the child (children before parent,
DFS post-order — see `dwow_core::tx::TransactionBuilder`).

### Child input/output structs

`TransferCallInput` / `TransferCallOutput` (and the Redeem analogues) are defined in
`client/transfer.rs` / `client/redeem.rs`. Invariants:

- `input.secret` is the owner secret; the commitment's public key is the **field element**
  `public_key = H(7, secret)` (PN uses Poseidon field-element keys, not EC points).
- `output.recipient = H(7, recipient_secret)` and `output.recipient_pub = PublicKey::from_secret(recipient_secret)`
  (the latter for AEAD note encryption).
- `input.commitment_blind` SHALL equal the `commitment_blind` used when the note was minted (`RegisterTypeV1` /
  `IssueV1`), so the recomputed `CapCommitment` matches the on-chain commitment.
- Pedersen value conservation: per token-id group, `Σ input.value == Σ output.value` **and**
  `Σ input.value_blind == Σ output.value_blind`. The builder derives a shared `value_blind` per
  input/output pair to satisfy this.

### Merkle path and the guard leaf

The PN commitment Merkle tree is initialized with a **zero guard leaf at position 0**
(`promissory_note/src/entrypoint/mod.rs` init). A parent that mints its own notes locally (e.g. a
test) MUST mirror this: append `MerkleNode::from_base(pallas::Base::zero())` first, then each minted
`commitment` in mint order. `input.leaf_position` is the leaf's 0-based index in that tree;
`input.merkle_path` is `tree.witness(mark, 0)` for that leaf.

### Proof count and order

One burn proof per input, one output proof per output, burn proofs first:

- `TransferV1` / `OtcSwapV1`: `proofs = [ Revoke_V2 per input, Transfer_V2 per output ]`.
- `RedeemV1`: `proofs = [ Revoke_V2 (burn), Redeem_V2 (zero-value receipt) ]`.

This order matches the namespace order `get_metadata` returns; the L2 verifier zips proofs and
metadata **positionally** (`zk_verifier.rs` `verify_core_tx_with_tables`).

### `signature_secret` derivation (V2)

The `Revoke_V2` circuit constrains, and publishes, a per-burn signature:

```
signature_secret = H(DOMAIN_SIGNATURE_SECRET=7, coin_secret, nullifier)
signature_public = H(7, signature_secret)          # constrained equal to the signature_secret witness
```

The prover SHALL derive `signature_secret` this way and feed it (not `ephemeral_signature_secret`)
as the circuit's `signature_secret` witness. This is the V1→V2 domain-separation upgrade; the
standalone `revoke.rs` is the reference, and `transfer.rs`/`redeem.rs` follow it.

### `tx_binding` / `tx_nonce` / `tx_commitment`

Every PN circuit constrains `tx_binding = H(DOMAIN_TX_BINDING=3, tx_commitment, tx_nonce)` as a public input, plus `tx_nonce`. The prover SHALL derive `tx_binding` from the actual `tx_commitment`/`tx_nonce` (not hardcode `0`). No `*ParamsV1` carries a `tx_binding` field (it was removed in `OBL-C198`); each carries only `tx_nonce`, and `get_metadata` derives `tx_binding` from the host transaction commitment and that nonce, so the published vector still commits to the proof's values. All inputs/outputs in one transaction share one `(tx_commitment, tx_nonce)` pair.

### Parent-side validation pairing

After bundling, the parent SHALL validate the child with the helpers in
`dwow_promissory_note_contract::validation`:

- `validate_child_contract_id(&child.contract_id, &stored_pn_cid)` — every role.
- `validate_child_value_commit(&child.data, expected_amount, blind_seed)` — where the parent must
  confirm the moved amount (issuers and most movers).
- `validate_child_redeem_v1(&child.data)` — issuers, for the receipt commitment.

See [the intermediary guide](promissory_note_intermediaries.md) for the role taxonomy.

## Best Practices

### For Issuing Contracts (Stablecoin, Bridge, Wrapped Tokens)

Issuing contracts create tokens via RegisterTypeV1 and mint commitments via IssueV1.
They are the **sole authority** for their token type and should enforce that
all burns route through them.

**Set spend_hook at mint time.** When calling `IssueV1` or `RegisterTypeV1`, set
`spend_hook` to your contract's `ContractId`. Every commitment of your token type
will carry this hook, and every RevokeV1 will trigger a callback to you.

```
IssueV1 commitment.spend_hook = my_contract_id
  → TransferV1 (preserves spend_hook in commitment hash)
    → RevokeV1 (spend_hook matches → callback to my_contract_id)
```

**Implement the spend_hook receiver.** Switch from `define_contract!` to
`define_contract_with_spend_hook!` and implement `process_spend_hook`:

1. Verify `payload.caller_contract_id` is the expected PN contract
2. Check nullifiers for replay (store in DB, reject duplicates)
3. Build update data for the `apply` phase

**Track redemption state.** Record nullifiers from spend_hook callbacks to
compute outstanding supply: `Outstanding = Minted - Redeemed`.

**Verify spend_hook on incoming commitments.** When your contract receives commitments
(via TransferV1 child calls), verify `output.spend_hook` matches your
contract ID. Since all 5 ZK circuits now expose `spend_hook` as a public
input, this value is available in the proof metadata.

### For Intermediary Contracts (DEX, Game Room, Insurance Market)

Intermediary contracts move tokens between participants but do not issue
them. They receive commitments from users and forward them to other users or
contracts.

**Verify spend_hook on received commitments.** If your contract expects commitments
with a specific spend_hook (e.g., only accepting commitments bound to a particular
issuer), verify it in the proof metadata before processing.

**Don't set spend_hook unless you're an issuer.** Intermediaries should
typically set `spend_hook = pallas::Base::zero()` on outputs they create.
Setting a non-zero spend_hook would route burns through your contract —
only do this if you have a specific reason to intercept burns.

**Validate child call amounts.** Use `validate_child_value_commit` to
verify that child TransferV1 calls move the expected amounts. The
deterministic blind derivation pattern keeps values private while
enabling cross-contract verification.

### Safe Patterns

| Pattern | Do This | Avoid |
|---------|---------|-------|
| Single spend_hook per burn | All inputs must share the same spend_hook | Mixing inputs with different spend_hook values |
| Zero spend_hook for unrestricted commitments | `spend_hook = pallas::Base::zero()` | Setting spend_hook without a receiver contract |
| Verify caller in receiver | Check `caller_contract_id` in process_spend_hook | Trusting the payload without caller verification |
| Track nullifiers | Store processed nullifiers in DB, check for duplicates | Processing callbacks without replay protection |
| Atomicity awareness | Callback failure reverts the burn — keep handlers fallible | Making external assumptions (oracle prices, cross-chain state) in spend_hook handlers |
| Test with zero spend_hook first | Verify burns work without callbacks before adding hook | Deploying spend_hook receiver without testing plain burns |

## Database Trees

```
PROMISSORY_NOTE_CONTRACT_COMMITMENT_SET_TREE        - commitment → () (existence set)
PROMISSORY_NOTE_CONTRACT_NULLIFIERS_TREE            - nullifier → spent (flat nullifier-marker tree; no SMT)
PROMISSORY_NOTE_CONTRACT_MERKLE_TREE                - Merkle tree of all commitments
PROMISSORY_NOTE_CONTRACT_INFO_TREE                  - contract metadata
PROMISSORY_NOTE_CONTRACT_COMMITMENT_ROOTS_TREE      - historical Merkle roots
PROMISSORY_NOTE_CONTRACT_NULLIFIER_ROOTS_TREE       - historical nullifier roots
PROMISSORY_NOTE_CONTRACT_TOKEN_REGISTRY_TREE        - asset_id → token_auth_parent
PROMISSORY_NOTE_CONTRACT_TOKEN_REGISTRY_ROOTS_TREE  - historical registry roots
```

## Files

```
src/contract/promissory_note/
├── Cargo.toml              # dwow_promissory_note_contract
├── pipeline.toml            # name = "promissory_note"
├── Makefile                 # WASM + zkas compilation
├── src/
│   ├── lib.rs               # PromissoryNoteFunction enum, constants, module declarations
│   ├── error.rs             # PromissoryNoteError enum
│   ├── model/mod.rs         # Commitment, Nullifier, Input, Output, all Params/Update types
│   ├── entrypoint/mod.rs    # WASM entrypoint (init, exec, apply, metadata)
│   ├── validation.rs        # Cross-contract validation helpers
│   └── client/              # Client API (feature = "client")
│       ├── mod.rs           # PromissoryNote struct, verify_received_capability()
│       ├── register_type.rs # RegisterTypeCallBuilder
│       ├── redeem.rs        # RedeemCallBuilder
│       ├── issue.rs         # IssueCallBuilder
│       ├── revoke.rs        # RevokeCallBuilder + create_revoke_proof()
│       ├── transfer.rs      # TransferCallBuilder
│       └── zkbins.rs        # the circuits' `.zk.bin` blobs, embedded
├── proof/
│   ├── register_type.zk     # RegisterTypeV2 circuit
│   ├── redeem.zk          # RedeemV2 circuit (receipt commitment, value=0)
│   ├── issue.zk           # IssueV2 circuit
│   ├── revoke.zk           # RevokeV2 circuit
│   ├── transfer.zk   # TransferV2 circuit
│   └── *.zk.bin             # Compiled ZK binaries
├── tests/
│   └── integration.rs       # Integration tests
└── README.md
```

## Appendix: Why Separate from NativeToken?

### Relation to Upstream

Upstream DarkFi uses a single `money` contract that handles both consensus
tokens AND DeFi tokens. DarkWow splits this into two contracts:

- **NativeToken** — consensus-critical subset (fees, coinbase rewards)
- **Promissory Note** — ERC-20 style DeFi primitive (tokens, transfers, swaps)

This split follows a **CONSENSUS FIRST, FEES SECOND, PRIVACY THIRD** philosophy:

| Priority | NativeToken | Promissory Note |
|----------|-------------|-----------------|
| 1. Consensus | PoWRewardV1 — block rewards | N/A |
| 2. Network Fees | FeeV3 — deterministic fee payment | N/A |
| 3. Privacy | N/A | Full privacy DeFi |

| Aspect | NativeToken | Promissory Note |
|--------|------------|-----------------|
| Purpose | Consensus (PoW rewards, fees) | DeFi tokens |
| Tokens | Single (DARK), hardcoded | Multiple, registered via RegisterType |
| Authorization | None (permissionless) | Backing capability proof |
| Deployment | Native (consensus-critical) | WASM genesis (ecosystem infrastructure) |
| Attack surface | Minimal | Broader (multi-token, composability) |

NativeToken is deliberately rock-dumb — no multi-token, no auth, no freezing —
to minimize consensus attack surface. If the consensus-critical native token
contract has a bug, the chain halts.

Promissory Note is a **WASM contract** deployed at genesis, not via Deployooor.
Despite being genesis-deployed, it is NOT consensus-critical — bugs in PN
cannot halt consensus, they only affect DeFi tokens. It carries the minimum
viable business logic for DeFi: token creation, minting with backing capability
proofs, private transfers, OTC swaps, and redemption.

### Genesis Deployment

PN is deployed at genesis alongside NativeToken and Deployooor. Its ContractId
is hardcoded as `PROMISSORY_NOTE_CONTRACT_ID` (poseidon hash of the prefix,
zero, and the constant 3). This provides a canonical well-known ID for every
DeFi contract that depends on it — bridge, stablecoin, DEX, escrow, and
lottery all store PN's contract ID for cross-contract routing.

Without a canonical PN, anyone could deploy replicas, fragmenting capability
resolution and breaking wallet discovery. Genesis deployment prevents this
while remaining entirely opt-in: the ecosystem is free to deploy alternative
token contracts via Deployooor. PN's genesis status is ecosystem infrastructure
— the same principle as ERC-20 pre-deploys on Ethereum testnets or the bank
module in Cosmos SDK.

See [NativeToken](native_token.md) for the native-side rationale.

## Related
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
 Contracts

- **[Stablecoin](stablecoin.md)** — Issues USDx tokens via RegisterTypeV1, manages
  CDP positions via IssueV1/RevokeV1 with spend_hook enforcement
- **[Bridge](bridge.md)** — Wraps external chain assets as promissory notes
- **[DEX](dex.md)** — Atomic swaps via bundled TransferV1 child calls
- **[NativeToken](native_token.md)** — Consensus token (DARK), the other half
  of the two-contract architecture

## References

- George Selgin, *Good Money: Birmingham Button Makers, the Royal Mint, and
  the Beginnings of Modern Coinage* (University of Michigan Press, 2008)
- [Object Capability Architecture](../arch/ocap.md)
- [Safety Patterns](../dev/contracts/safety.md) — Flakey pattern catalog and hardening principles
- [Composability](composability.md) — Cross-contract call patterns
- [Standards](../dev/contracts/standards.md) — Security standards reference
- [Intermediary Contract Audit](promissory_note_intermediaries.md) — Full audit of all
  21 PN-interacting contracts: spend_hook enforcement, redemption readiness, validation gaps
