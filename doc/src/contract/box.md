# Box — ZK Capability Container (L1)

## The Primitive Capability

Box is the capability to delegate — the ZK-native equivalent of Agoric's
Invitation. It holds an arbitrary capability and transfers it via linear
consumption. In L1, the Box is not a persistent mutable container. Each
operation is a consume+create: the old box state is nullified and a new
state leaf is appended to the Merkle tree. The box_id binds state transitions
in the ZK witness but is never exposed as a public input.

## Operations

| Operation | Opcode | Circuit | What It Proves |
|-----------|--------|---------|---------------|
| `Initialize` | 0x00 | — | Genesis initialization |
| `Put` | 0x01 | `put.zk` | Poseidon ownership proof. Nullifier consumes old state. Merkle inclusion of old state. New state commitment appended. |
| `Take` | 0x02 | `take.zk` | Same as Put. Nullifier consumes current state. |

## Barbs

### Put
| Barb | Mechanism |
|------|-----------|
| `↓spend` | Circuit constrains `owner_pub == poseidon_hash(DOMAIN_SIGNATURE_SECRET, owner_secret)` |
| `↓nullify` | Circuit constrains `nullifier == poseidon_hash(DOMAIN_NULLIFIER, owner_secret, box_id, old_state_nonce)` |
| `↓prove-inclusion` | Circuit constrains `merkle_root(leaf_pos, path, leaf) == expected_root` where `leaf = poseidon_hash(DOMAIN_MERKLE_LEAF, box_id, old_contents_commit, old_state_nonce, owner_pub)` |
| `↓commit` | Apply appends new leaf to Merkle tree, marks nullifier in DB |

### Take
Same barbs as Put.

## The Four-Component Flow

Every operation follows the same architectural pattern:

1. **Circuit** (`put.zk` / `take.zk`): All `constrain_instance` values are
   caller-provided witnesses. The circuit computes cryptographic values and
   constrains them equal to the witnesses via `constrain_equal_base`.

2. **Params** (`PutParams` / `TakeParams`): Every `constrain_instance` position maps to a field except `tx_binding`, which the host's `get_metadata` derives from the host transaction commitment and `tx_nonce`; the caller supplies `nullifier`, `expected_root`, `new_leaf`, `tx_nonce` (and `box_tag` for `Take`).
   **What the circuit needs but a verifier does not is not a param.** `box_id` and
   `state_nonce` were, until 2026-09-26, and are now `note:` witness sources served from
   the wallet's own record — §2 promises an observer learns "not which resource was
   operated on", §5.5 says `box_id` "is never a public input", and a value in `Call.data`
   is plaintext committed to by the transaction hash. `scripts/check-l1-wire-conformance.sh`
   holds the rule and declares the residue: the two contents commitments, and
   `new_state_nonce`, which the *prover* must supply because the circuit constrains it to
   `old + 1` and no `note:` field yields a successor.

3. **Metadata** (`get_metadata`): Echoes the params fields and derives `tx_binding = poseidon_hash(DRK_POSEIDON_DOMAIN_TX_BINDING, host tx_commitment, params.tx_nonce)` in both `put_metadata` and `take_metadata`.

4. **Exec** (`process_instruction`): Validates nullifier unspent via
   `db_contains_key`. **Apply** (`process_update`): Appends leaf to Merkle
   tree via `merkle_add`, marks nullifier via `db_set`.

## Data Model

```
box_leaf  = poseidon_hash(DOMAIN_MERKLE_LEAF, box_id, contents_commit, state_nonce, owner_pub)
nullifier = poseidon_hash(DOMAIN_NULLIFIER, owner_secret, box_id, state_nonce)
owner_pub = poseidon_hash(DOMAIN_SIGNATURE_SECRET, owner_secret)
box_tag   = poseidon_hash(DOMAIN_COMMITMENT, box_id, contents_commit)   # the parent-facing term
```

## The Wire — what a call publishes

`privacy.md` §2 promises that an L1 observer sees "only a nullifier and a Merkle root — not which
resource was operated on, not by whom, not what's inside", §5.5 says `box_id` "is never a public
input", and §2.4's table has Box hiding "which box … in Poseidon commitment". A value in `Call.data`
is none of those things: it is plaintext, and the transaction hash commits to every byte of it. So the
params are the public inputs and nothing else, and this table is the contract of that:

| Call | Carries | Does **not** carry | Header |
|---|---|---|---|
| `Put` | `nullifier`, `expected_root`, `new_leaf`, `tx_nonce`, `leaf_pos`, `merkle_path`, `proof` | `box_id`, `old_state_nonce`, `new_state_nonce`, `old_contents_commit`, **`new_contents_commit`**, `tx_binding` (derived) | 100 bytes |
| `Take` | **`box_tag`**, `nullifier`, `expected_root`, `tx_nonce`, `leaf_pos`, `merkle_path`, `proof` | `box_id`, `state_nonce`, `contents_commit`, `tx_binding` (derived) | 100 bytes |

**`Take`'s `box_tag` is the one parent-facing term, and it is a one-way function of the object.**
`box_tag = poseidon(4, box_id, contents_commit)` (`model::derive_box_tag`), constrained in
`take.zk` against the same witnesses the leaf folds in. A parent that knows the box's id and
contents commitment names it with the tag; neither value reaches the wire, and a proof carrying an
arbitrary tag fails verification. `escrow::ClaimV1` compares it against the tag it derives from its
own record, which is what makes a claim a claim of *that* escrow's box. This replaced the
`contents_commit` field that was on the wire for escrow (`OBL-C184`): the tag is strictly less
information and `scripts/check-l1-wire-conformance.sh` now declares **no** leak. The privacy limit
is stated in `privacy.md`: for a consumer whose preimages are derivable from public data (escrow's
are), the tag is computable too; it removes the literal commitment, not the link.

**How the removed values reach the circuit.** Three routes:

* `box_id`, `state_nonce` and the *consumed* box's contents (`Put`'s `old_contents_commit`, `Take`'s
  `contents_commit`) are `note:` witness sources served from the wallet's own record —
  `CapRecord.object_id`, `.state_nonce`, `.user_data`, mapped in `bin/dww/src/lib.rs`'s
  `cap_record_note_fields` and read out of the note by `bin/dww/src/scan.rs`.
* `new_state_nonce` is `derived:increment:1` — `put.zk:63-64` computes `base_add(old_state_nonce, ONE)`
  and constrains it, so the successor is the circuit's own value and needs no caller input. The reason
  this page used to give for publishing it — *"the prover must supply it … where Purse's circuit
  derives its own"* — was false, and `Purse` was the contract that showed it.
* **`new_contents_commit` is a parameter that is `off_wire`** — the caller chooses what the box will
  hold, the prover binds it, and `encode_params_values` does not write it. Before that tag existed the
  only way to publish it was the only way to supply it, which is why it was on the wire.

**The note now carries what the box holds** — as the **commitment**, never a preimage. `Put` emits
`{commitment, state_nonce, box_id, user_data}` encrypted to the holder, where `user_data` is the
contents commitment the circuit folded into the leaf; `cap_record_note_fields` and `scan.rs` map it to
`CapRecord.user_data`, which is the existing, persisted slot. **This is what makes a box legible to its
own holder**, and it is a separate thing from the wire: a box's contents were never published after
unit 4, and were never *available* either — opaque to observers, which is right, and to their holder,
which is not. The box layer never receives a preimage, so it cannot leak one; the preimage of an
application's commitment belongs to that application.

**The note also carries the trajectory** (§C.8.2, `OBL-C181`): `nullifier` and `merkle_root`, both
circuit-constrained witnesses of the consumed box — its nullifier (slot 5) and the root that anchored it
(slot 6). A holder, or a consumer holding only the note, can match the new box to the object that produced
it and to the state it came from. The third field that section used to require, the new leaf's position,
is **structural rather than a note field**: the tree assigns a position when the call is applied, after
the note is built, and the scan recovers it by replaying the contract tree in call order. §C.8.2 was
corrected in the same change rather than carrying a value the note cannot prove.

## Database Trees

| Tree | Purpose |
|------|---------|
| `nullifiers` | Spent nullifiers (flat DB) |
| `info` | Merkle tree data, root pointers |
| `box_roots` | Historical Merkle roots |

## Circuit Version

Box is L1. There is one circuit per operation — no version suffixes.
Circuits use domain-separated Poseidon hashes (HAZOP RC3).

## Composing Contracts

| Contract | What the Box Delegates |
|----------|----------------------|
| [escrow](escrow.md) | Seller claim authority — `ClaimV1` requires a `Box::TakeV1` (0x02) child |

`escrow` is the only contract that makes a `Box::TakeV1` child call. `drain_protection`,
`subscription` and `dao_escrow` were listed here and do not: `drain_protection` writes the
genesis `BOX_CONTRACT_ID` into its info tree and never calls it, and `subscription` and
`dao_escrow` contain no Box reference at all. What delegates spend authority in those
contracts today is `promissory_note::transfer_v1` (escrow's counterpart on the value side).

## References

- [Privacy Model](../arch/privacy.md) — L1/L2, consume+create model, architectural principles
- [Contract WASM Type System](../arch/contract-wasm-type-system.md) — Four encoding boundaries
- [O-Cap Model](../arch/ocap.md) — Box in the O-Cap stack
- [Safety](../dev/contracts/safety.md) — the four-component L1 operation architecture
- Source: `src/contract/box/`
