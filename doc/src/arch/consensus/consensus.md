# Consensus

*The title carried `[IMPLEMENTED]` until 2026-10-11 (`F-314`). It was the only title
in the tree with a status tag, and the Implementation Status table below contradicts
it — that table carries `[VISION]` and `**NONE — by decision**` rows, which is the
honest form: status belongs to the item, not to the document. Read that table.*

DarkWow uses **Uncle Merkle consensus** with RandomX Proof-of-Work. This is the only
active consensus mechanism. All supported networks (`darkwow-devnet`, `darkwow-testnet`)
use the same linear blockchain architecture in `src/linear/`. See
[What's Different from Upstream](../../about/differences_from_upstream.md) for the fork
rationale and architectural divergence.

## Implementation Status

| Feature | Status | Code Location |
|---------|--------|---------------|
| Uncle Merkle consensus (RandomX PoW) | [IMPLEMENTED] | `src/linear/` |
| Uncle block creation + merkle tree | [IMPLEMENTED] | `src/linear/src/block.rs` |
| Uncle proof verification (stateless) | [IMPLEMENTED] | `src/linear/src/validation.rs` |
| Pin reward (value-level) | [IMPLEMENTED] | `src/linear/src/chain_state.rs` |
| Pin reward (Pedersen commitment split) | **[PARTIAL]** — value-level split implemented; Pedersen per-uncle commitments not implemented | `validation.rs` (`check_uncles`, the derived `pin_confirmed` check at `:406-415`; the split is *verified* as integer arithmetic by `supply_chain.rs::verify_uncle_split`, not as a commitment equation — see `uncle_merkle.md`) |
| Exponential reward schedule | [IMPLEMENTED] | `src/sdk/src/blockchain.rs` (`expected_reward` `:1045`, `fixed_pow_decay` `:1067`) |
| nullifier_root block header verification | **[RESERVED — not implemented]** | The field is `[0u8; 32]` at every construction site and is in the PoW preimage; nothing compares it. See Phase 6 below. |
| Supply audit (Pedersen mass balance) | [IMPLEMENTED] | `src/linear/src/proof_of_token_balance.rs` |
| Target adjustment algorithm | [IMPLEMENTED] | `src/linear/src/consensus.rs` |
| mark_mined — 5 block acceptance paths | [IMPLEMENTED] | `bin/dwowd/` (5 call sites) |
| Caribina (Arweave) anchoring | [IMPLEMENTED] | `src/linear/src/caribina/` |
| Monero merge-mining anchoring | [PARTIAL] — merge mining is implemented; the anchor fields are never written and `verify_monero_anchor` has no production caller (`OBL-C67`) | `src/linear/src/monero/` |
| Sharding (uncle merkle topology) | [VISION] | Design exploration — see [scaling.md](scaling.md) |
| Parallel contract execution | [VISION] | Gated on wasmer thread safety |
| Block size cap | **NONE — by decision** | There is no cap; see "Block and Payload Size" below |
| P2P payload cap on block data | **NONE — by decision** | Frame bounds exist and are policy, never validity; see the same section |

## Block and Payload Size

**There is no block size cap.** DarkWow does not bound a block by its serialized
byte length, and a node SHALL NOT reject a block for being too large. This is
stated as a fact about the protocol rather than left to be inferred from the
absence of a constant, because a cap was previously invented into this vacuum and
enforced as block validity (see the note below).

**A block's resource bound is `BLOCK_GAS_LIMIT`** (`src/linear/src/block.rs`),
enforced deterministically during execution as `BlockGasLimitExceeded` — **but not
at genesis**, which this paragraph asserted until an adversarial audit read the
code. Genesis deployment transactions are routed around the gas-accounted job loop
(`execution.rs`: `if is_genesis && is_genesis_deployment_tx(tx) { continue; }`) and
`apply_genesis_deployments` performs no gas check at all. Genesis's integrity is the
pinned hash, not a resource bound.

**Gas is not, however, a bound on a block's *bytes*.** An earlier revision of this
paragraph said gas accounting "is the consensus bound on what a block may contain".
It is not. Gas prices *executed instructions*, and the byte-carrying fields — proof
witnesses, `encrypted_note`, call data, and entire uncle transaction lists — add
size without adding gas. `db_set`'s charge is per *state-write byte*
(`ptr_len − existing_len`), not per payload byte, so a `BLOCK_GAS_LIMIT` of 10¹¹
permits on the order of 10¹¹ bytes. **There is currently no byte bound on a block at
all** — a known open regression recorded in the rails table below, not a settled
design.

**If a cap is ever introduced, it SHALL be decided from testing.** The determiner
is a measured payload distribution against a measured node capacity — never a
number chosen to make a test pass, never a round number carried in from another
chain, and never a constant inherited from one that already exists. The two
bounds in this repository that were set this way are the model to follow:

- `src/linear/src/sync_types.rs` — the `Blocks` message `MAX_BYTES` is **32 MiB**
  (`MAX_BLOCK_BATCH`), derived from a *measured* largest payload: the genesis block,
  whose 9 contract-WASM deployments measure **~11.35 MiB**, plus headroom.
- `bin/dwowd/src/proto/linear_broadcast.rs` — the block-broadcast receive bound is
  **32 MiB**, registered as `BlockBroadcast`'s `Message::MAX_BYTES` from
  `MAX_FRAME_PAYLOAD` (`linear_broadcast.rs:105-115`); the 100 MB `MAX_GENESIS_SIZE`
  remains only as the decode-side allocation guard inside `decode_async`
  (`linear_broadcast.rs:214-224`), ~8.8x the measured ~11.35 MiB genesis.

**Both bullets were wrong here until 2026-09-25, in the section written to make
these numbers derivable.** The first said 16 MiB where the code enforces 32. The
second quoted a *"6x the expected ~15 MB genesis"* comment that the same commit had
already replaced with an 8.8x-of-measured figure. A normative section that miscites
the code it derives from is precisely the defect class this pass exists to remove —
and an adversarial audit found it in this section, one commit after it was written.

A future cap SHALL be specified **here, before it appears in code**, and its
derivation SHALL be recorded with it.

### The transport frame bound: 32 MiB

The byte bounds in the protocol are **per-rail transport frame bounds**, applied
before allocation. They are **not** block-size caps and they do not make any block
or transaction invalid — an over-limit frame is dropped, never interpreted as bad
data.

Its derivation, which is what distinguishes it from the 4 MiB it replaces:

| Input | Value | How obtained |
|---|---|---|
| Largest contract WASM | 1.43 MiB (`deployooor`) | measured over all 32 artifacts, 2026-09-25 |
| All 32 contract WASMs | 10.22 MiB total, 335 KB mean | measured, same |
| Measured worst-case block | **~11.35 MiB** | the genesis block's 9 contract-WASM deployments, which forced the sync rail from 10 MiB to 16 MiB (`7135d58921`) after it was dropped at the wire |
| Largest single deployment block | 8.78 MiB | measured, `test_all_contracts_deploy` |
| Headroom | 4x contract growth | a contract ~4x `deployooor` puts a deployment block near 18 MiB |
| **Chosen bound** | **32 MiB** | ≥ the 18 MiB growth case, with margin |

**Why it is generous rather than tight.** Fees bound *volume* — what a peer can
afford to store — and the mempool separately bounds the count. So this bound's
remaining job is only to stop a single frame claiming a multi-gigabyte length,
which any value of this order achieves. A tight bound buys no additional security
and refuses legitimate data; that is what the 4 MiB value did, and it is why this
one is set above the measured worst case rather than near it.

**The rails do NOT all state the same figure, and an earlier version of this
section asserted that they did.** An adversarial audit refuted it. The truth:

| Rail | Bound | Enforced? |
|---|---|---|
| sync frame (`MAX_FRAME_PAYLOAD`) | 32 MiB | yes — rejected before allocating |
| `Blocks` message (`MAX_BLOCK_BATCH`) | 32 MiB | yes |
| block broadcast, receive (`Message::MAX_BYTES`) | 32 MiB | yes — checked in `message_publisher` (`M::MAX_BYTES > 0 && length > M::MAX_BYTES`); the 100 MB `MAX_GENESIS_SIZE` remains only as an inner decode-side `take` allocation guard in `decode_async` |
| block broadcast, boundary codec | — | **removed.** `dwow_core::impl_boundary_codec!` has no reader anywhere in the tree and the macro's arguments were dropped with it; the live bound is `Message::MAX_BYTES`, registered for `BlockBroadcast` at `bin/dwowd/src/proto/linear_broadcast.rs:105-115` (the sync message registrations are at `src/linear/src/sync_types.rs:359-362`). This row read "32 MiB — **no — inert**" until 2026-10-12 (`F-355`), presenting a rail that had been deleted. |
| transaction (`TX_MAX_BYTES`) | 32 MiB | yes |
| unknown-command drain (`MAX_INBOUND_PAYLOAD`) | 32 MiB | yes |
| `MAX_BATCH_BYTES` (batching target) | 12 MiB | trims a batch, never rejects |

`BlockBroadcast` is registered with `MAX_BYTES = dwow_chain::sync_connection::MAX_FRAME_PAYLOAD`
(32 MiB) at `bin/dwowd/src/proto/linear_broadcast.rs:105-115`, so the
`message_publisher` length check (`M::MAX_BYTES > 0 && length > M::MAX_BYTES`,
`src/net/message_publisher.rs:283-290`) applies to block broadcast frames:
over-32-MiB frames are rejected as `PolicyRefused`. `MAX_INBOUND_PAYLOAD` is also
32 MiB (`src/net/message.rs:137`). The 100 MB `MAX_GENESIS_SIZE` remains only as
the decode-side `take` allocation guard inside `decode_async`
(`linear_broadcast.rs:214-224`); it is not the broadcast rail's effective bound,
and the earlier `MAX_BYTES = 0`/100 MB mismatch is no longer present.

The rule that must hold is the one the previous arrangement violated: **a rail that
carries a block must accept what another rail accepts, and a drain bound must be at
least as large as the block bound.** That arrangement had the sync rail at 16 MiB,
the broadcast rail at 4 MiB and the drain at 4 MiB, so the same block was relayable
by one rail and peer-banned by another. The surviving `MAX_GENESIS_SIZE` 100 MB
`take` is an allocation guard inside the 32 MiB frame check, not a wider acceptance
bound.

**A node-local bound is a policy bound, not a validity rule.** A node may apply a
local resource limit — an allocation guard, a rate limit, a frame size — and such
a limit SHALL NOT cause the node to treat data as *invalid*. The distinction is
not pedantic: a rejection is a consensus statement, and two nodes with different
resource policies would refuse each other's blocks, which is a chain split by
policy. If a bound is to reject, it is a consensus rule and belongs in this
document with a derivation; if it is not, it may drop, defer, throttle, or refuse
to serve — but it MUST NOT declare the data invalid.

### Why this section exists

A `MAX_BLOCK_SIZE = 4 * 1024 * 1024` stood in `src/linear/src/block.rs` until
2026-09-25. It cited *"single source of truth pinned across nodes (L1 barrier
#7)"* — and **"L1 barrier" appears in no document in this repository**; the
barrier list was deleted on 2026-09-22. The value traces to a bulk remediation
commit whose message says only *"Add 4 MB size cap on block decode"*. It was
enforced as block validity in `block_acceptor.rs`, and it rejected a legitimate
contract-deployment block, reporting a block 2.2x over its limit as being
*"within 1%"* of it. It had then reproduced into four constants, two of which
cited it as their entire justification. The lesson recorded here is not about
that number: it is that an unspecified bound is a *policy*, and a policy that
decides validity is a consensus rule by another name.

## Why Uncle Merkle

The linear blockchain resolves chain splits the Bitcoin way: miners follow the
most-work chain, and a block that loses the fork race is not discarded — it
earns a partial pin reward as an uncle. Uncle Merkle consensus is:

- **Statelessly verifiable** — pin verification is pure merkle math + RandomX PoW
- **Pareto efficient** — no wasted mining work
- **Deterministic** — same block = same result every time

See [What's Different from Upstream](../../about/differences_from_upstream.md) for
the full comparison.

## Current Design: Uncle Merkle with Pin Mechanism

### The Pin Mechanism

The linear blockchain uses a **use-it-or-lose-it pin mechanism** for uncle blocks:

**Rules:**
1. Canonical chain is **obligated** to offer a pin to valid uncle chains
2. Pin reward: 50% at depth 1, halving each depth (25%, 12.5%, 6.25%...)
3. Uncle chain has a **one-time** option to accept or reject the pin
4. If accepted: Uncle gets pin reward, canonical absorbs all uncle transactions

### HAZOP Consensus Hardening (2026-07-31)

Several validation gaps were closed as part of the HAZOP remediation:

- **Monero coinbase Merkle proof (H-14, M-3):** Competing blocks and uncle chain
  extensions now verify `is_coinbase_valid_merkle_root()` for `PowSource::Monero`
  blocks. Previously only the canonical path checked this — competing/uncle Monero
  blocks were validated via a meaningless RandomX hash.

- **Uncle chain extension difficulty (H-15):** Blocks extending an uncle chain must
  meet the proper `get_next_work_required` target for their height. Previously they
  were only checked against absolute min/max bounds (1 to `u32::MAX`), allowing
  trivially-easy uncle chain extensions.

- **Block reward check (H-1):** the host requires `total_reward` to equal the exact
  emission schedule (`block_acceptor.rs:384-410`); the old 2x sanity cap was removed and is
  subsumed by that exact check.
5. If rejected: Uncle loses coinbase entirely, canonical absorbs transactions anyway

**Why this is elegant:**
- **No secret mining incentive**: By the time an uncle publishes, canonical already has the transactions
- **No uncle-farming**: Canonical must offer, cannot refuse a valid uncle
- **No complex multi-step distribution**: Simple one-shot accept/reject decision
- **Fork absorption**: Uncle chain gives up reward but gains inclusion

**The equilibrium:**
Rejection is strictly dominated - accepting gives 50%+ reward, rejecting gives 0. Rational miners always accept.

### Uncle Merkle Structure

Uncle blocks are referenced in canonical blocks via a merkle tree:
- Uncle merkle root stored in canonical block header
- Merkle proof provides stateless verification
- Merkle-proof verification is stateless given a header, proof, root, and per-height
  target, but full block acceptance requires chain state: each uncle's target is
  resolved from chain history (`block_target_at`) and cross-block dedup requires the
  stored uncle-hash set (`stored_uncle_hashes` from the `uncles` sled tree). Uncles
  are persisted in `uncles` and `uncles_by_height` at connect.

### Reward Distribution

The canonical block pays pin rewards from its own block reward - **no over-minting**:

| Uncle Depth | Pin Reward | Uncle Gets | Canonical Gets |
|-------------|------------|------------|---------------|
| None        | -          | -          | 100%          |
| 1           | 50%        | 50% of block reward | 50% (100% - 50%) |
| 2           | 25%        | 25% of block reward | 75% (100% - 25%) |
| 3           | 12.5%      | 12.5% of block reward | 87.5% (100% - 12.5%) |

**Invariant:** `canonical_reward + sum(uncle_rewards) = base_reward` (exactly 100%)

## Supply Audit Capability

NativeToken provides a **proof of token balance** — an active consensus rule
enforced at every block acceptance path in `dwowd`. It combines a per-block
Pedersen mass balance check with the cumulative supply commitment chain
(`S_H = S_{H-1} + C_H`) to prove that no hidden darkw minting occurs beyond
the coinbase reward.

### MassBalance Naming Convention

Per [fee-spec.md §0](fee-spec.md) and [type-system.md §8.2](../type-system.md),
types participating in the Pedersen mass balance proof carry the `MassBalance` prefix:

| Type | Selector | Role |
|------|----------|------|
| `MassBalanceCoinbaseV1CallData` | `0x05` | Block-opening coinbase nullifier claim |
| `MassBalanceFeeCollectV1CallData` | `0x06` | Fee accumulator verification + miner mint |
| `MassBalanceFeeV3CallData` | `0x08` | Single-domain: `↓pay-fee` [mass_balance] (plaintext fee + tier) |

The `MassBalance` prefix is a strong signal: code referencing these types
participates in the consensus-critical block proof. `verify_proof_of_token_balance`
checks the per-block Pedersen mass balance for `BurnV1`, `TransferV1`, `SpendV1` and
`FeeV3` calls; it skips the coinbase (`PoWRewardV1`), `FeeCollectV1`, `UncleMintV1`
and `MintV1`. The cumulative supply chain `S_H = S_{H-1} + C_H` is enforced by the
plaintext `PoWRewardV1` entrypoint. `FeeCollectV1` is verified in plaintext against
`fees_db`, duplicate-commitment and `token_commit` checks and is not checked against
the Pedersen cumulative chain; if `FeeCollectV1` is intended to be under the
cumulative audit, that is an unmet requirement. A
`MassBalanceFeeV3CallData` carries the mass_balance barb (`↓pay-fee`, value
conservation); mempool admission needs no barb — the fee is plaintext in
`FeeParamsV3` and the tier gate is a plain comparison (mempool.md §5.2).

### Process Engineering Context — The Flow Meter

The supply audit is best understood through a process engineering analogy.
In a chemical plant, you cannot see inside a pipeline, reactor, or distillation
column. You instrument the process: flow meters measure throughput, pressure
gauges measure driving force, control valves regulate flow rate. The readings
don't tell you what individual molecules are doing — but they prove that mass
entering the system equals mass leaving it, and that the flow rate matches the
valve setting.

The DarkWow fee architecture maps directly to these concepts. The supply audit
is the **flow meter** — it proves what comes in equals what comes out per
consensus rules. The fee signalling system (see `fee-spec.md §0.1`) is the
**control valve** — it regulates transaction flow into the mempool.

**The Meter Chain (per block):**

```
Coinbase (0x05)         FeeV3 × N (0x08)           FeeCollectV1 (0x06)
───────────────         ────────────────            ──────────────────
Opens the meter          Pulses the totalizer        Closes + reads meter
                         
Creates coinbase         Each plaintext fee          Verifies claimed total
UTXO at position 0       adds to fees_db[height]     matches fees_db[height]
                         
                                                    Transfers fee pot
                         fee₁                        to miner
                         + fee₂                      
                         + ... + fee_N               Zeroes the pot
                         = totalizer reading         
```

**Why plaintext for the meter:** Fees are per-block public totals
(privacy-model.md §2). Each FeeV3 call carries its fee in the clear, the
contract accumulates it into `fees_db[height]` as a plain u64, and FeeCollectV1
checks `total_fees == fees_db[height]` before minting the pot to the miner and
zeroing it. No commitments, no blinds, no proofs — the total is published by
design, so hiding individual fees would leak nothing and verify nothing.

**Meter fraud = hidden inflation:** If the mass balance check could be bypassed,
a miner could mint arbitrary amounts of darkw by forging the coinbase reward
beyond the emission schedule. This is exactly the ZCash Orchard exploit class
(see Motivation below). The supply audit is the defense-in-depth: even if a
mass-balance ZK circuit has a soundness bug, the Pedersen external audit catches
the inflation because the forged commitment won't match the expected value.

**Separation of concerns:**

| Function | Domain | Analogy Component | Specification |
|----------|--------|-------------------|---------------|
| Mempool admission | fee_signalling | Control valve | `fee-spec.md §7` |
| Fee window adaptation | fee_signalling | PID controller | `fee-spec.md §12` |
| Per-block mass balance | mass_balance | Flow totalizer | This section |
| Plaintext fee pot | mass_balance | Totalizer register | `fees_db[height]` (`entrypoint/mod.rs`) |
| Cumulative supply chain | mass_balance | Meter log (historical record) | `proof_of_token_balance.rs` |

See: `fee-spec.md §0.1` for the process engineering analogy and the fee_signalling
control valve. See: `consensus-coinbase.md §2-3` for the meter endpoint events
(coinbase open, FeeCollectV1 close).

### Motivation: The Orchard Exploit (May 2026)

In May 2026, a missing circuit constraint was discovered in the Orchard shielded
pool. The circuit had an under-constrained elliptic-curve check that allowed false
inputs to produce valid ZK proofs. The bug existed undetected for four years.

**Why Orchard had no defense:** The Orchard pool had no supply audit capability.
Supply verification relied entirely on per-transaction balance checks. When a
single circuit constraint was missing, the entire edifice collapsed. There was
no independent, cross-transaction audit mechanism. The network still cannot
cryptographically prove the bug wasn't exploited.

### How It Works: Two Properties of the Same Capability

The Pedersen cumulative commitment chain is a single capability verified through
two independent cryptographic properties:

#### Property 1 — Entrypoint Verification (in the clear)

Every PoWRewardV1 call is verified in the clear: the WASM entrypoint checks
`S_H = S_{H-1} + C_H` via `pedersen_add` and enforces
`pr.input.value == expected_reward(height)` EXACTLY (consensus-coinbase.md
§17.3). Depends on **Pedersen commitment binding**.

#### Property 2 — Pedersen Binding (External Audit)

Any node can read the stored cumulative state — `(S_H, blind, total_supply)`,
the values the coinbase WASM execution committed — via the
`blockchain.get_cumulative_supply` RPC endpoint and check the
`S_H = S_{H-1} + C_H` identity against the plaintext coinbase params. This
check **does not verify a single ZK proof**. It is pure Pedersen arithmetic.
Depends on **Pedersen commitment binding** (the discrete log between `G_v`
and `G_r`). The coinbase blind is poseidon-derived from the miner's private
per-block key, so it is not re-derivable from public data — the endpoint
returns stored state rather than a recomputation.

#### Why Two Properties Matter

An entrypoint logic bug alone cannot hide inflation from the external audit —
the forged `S_H` won't match `pedersen_commit(expected_supply, expected_blind)`.
Conversely, a Pedersen binding break alone cannot fool the entrypoint's
`ec_add` check. Both properties verify the same fact (supply integrity) through
different code paths.

### Active Consensus Enforcement

The proof of token balance is an **active consensus rule** — it is enforced at
every block acceptance path in `dwowd` (P2P broadcast, built-in miner, RPC miner,
stratum, merge mining, and consensus sync). A block that fails the mass balance
check is rejected before it can be applied to the chain.

The check has two components:

1. **Per-block Pedersen mass balance**: For every native token call in the block,
   all `Input.value_commit` and `Output.value_commit` Pedersen points are summed.
   The equation `Σ outputs + Σ burns + Σ fees == Σ inputs` must hold for darkw
   token. This proves that non-coinbase transactions do not secretly mint new supply.

2. **Cumulative supply chain**: The PoWRewardV1 entrypoint verifies in the clear
   that `S_H = S_{H-1} + C_H` via `pedersen_add`, and that the new cumulative
   commitment matches the expected value from the emission schedule.

Together, these prove that the only new darkw entering circulation is the coinbase
reward specified by the emission schedule.

The implementation is at `src/linear/src/proof_of_token_balance.rs` (always
active). The Python model at `contrib/model/proof_of_token_balance.py`
demonstrates the mass balance equation with test vectors.

### Uncle Coinbase Split and Supply Audit

When uncles with accepted pins are included in a canonical block, the coinbase
SHALL be split at the consensus level using Pedersen commitment subtraction. The
full mass balance proof is specified in [Uncle Merkle Consensus](uncle_merkle.md#formal-specification).

The key equation:

```
C_base = C_effective + Σ C_uncle_i
```

where `C_base` is the plaintext coinbase's Pedersen value commitment (the full base
reward `expected_reward(H)`), `C_effective` is the canonical miner's share, and
`C_uncle_i` are deterministic uncle reward commitments. The mass balance holds
by Pedersen additive homomorphism — the split neither creates nor destroys
value. No new ZK proofs are needed.

**Current implementation (value-level, not commitment-level):** The code enforces
only the value equation. `CumulativeSupplyChain::verify_uncle_split(base_reward,
block.header.total_reward, &[total_pin])` checks
`header.total_reward + Σ accepted pin_confirmed == expected_reward(height)`
(`src/linear/src/supply_chain.rs:318-331`), and is called from `connect_block`
(`src/linear/src/chain_state.rs:1244-1252`). The per-uncle Pedersen audit
commitments `C_uncle_i = u_i·G_v + r_i·G_r` and deterministic blinds
`r_i = blake3(uncle_hash || u_i || H)` are specified in `uncle_merkle.md` but not
implemented (`OBL-C85`; see the status there). Property 2's per-`r_i` verification
is therefore an unmet requirement, not a live check.

The header field `total_reward` SHALL equal the canonical miner's effective
reward:

```
total_reward == canonical_reward == base_reward − Σ pin_confirmed_i   (accepted uncles only)
invariant: total_reward + Σ pin_confirmed_i == base_reward
```

The invariant is enforced by `verify_uncle_split()` in `connect_block()` before
the block reaches disk.

The two-property supply audit system covers uncle splits:

- **Property 1 (plaintext entrypoint)**: `pow_reward_v1` SHALL verify
  `new_cumulative_commit == old_cumulative_commit + C_base` where `C_base` is the full
  base reward commitment. The entrypoint does not know about the split — it checks the
  total was minted correctly, in the clear (no ZK proof rides on the coinbase).
- **Property 2 (Pedersen binding — requirement, not implemented)**: Any node SHALL be
  able to recompute every `r_i` deterministically and verify
  `C_effective + Σ C_uncle_i = C_base` for every block, using only public data (uncle
  hashes, pins, heights). No node currently computes `C_uncle_i` or `r_i` (`OBL-C85`);
  the live check is the value-level `verify_uncle_split()` above.

Together: the **plaintext entrypoint check** guarantees correct total emission — there is
no ZK proof on the coinbase (`transaction.rs:241-244`) — while correct distribution is
currently enforced only at value level; the Pedersen per-`r_i` verification is specified
but unmet. The distribution check could be bypassed by a commitment mix-up, but it cannot
create value; a Pedersen binding break could falsify a split, but not increase total
supply.

> **Status:** full uncle minting is implemented via `UncleMintV1` (0x07):
> `build_uncle_mint_tx` creates one note per accepted uncle; `connect_block` persists
> each `output.commitment` in the block batch and `commitment_set`
> (`chain_state.rs:1437-1460,1695-1709`); `block_acceptor` binds each note's value and
> key to an included uncle and checks the value sum against Σ pin
> (`block_acceptor.rs:496-547`); `disconnect_block` removes those commitments
> (`chain_state.rs:2045-2061`). This is distinct from the unimplemented per-uncle
> Pedersen audit commitments `C_uncle_i`. See
> [uncle_merkle.md §Uncle Minting & Maturity](uncle_merkle.md#uncle-minting---maturity).

### Economic Implications

Nodes reject blocks that fail the mass balance check. The proof of token balance
ensures that total supply cannot exceed the emission schedule. Exchanges, holders,
and auditors can independently verify circulating supply without trusting any
single party — the check is reproducible from public block data.

### Testing Benefits

The linear blockchain's consensus model is **ideal for testing**:

1. **Deterministic**: Same input → same output every time. No race conditions.
2. **Explicit reorgs**: a heavier chain triggers `disconnect_block`; deterministic state
   transitions mean the same blocks always produce the same result, so a reorg is a
   recorded transition rather than an ambiguous speculative commit.
3. **Stateless uncle verification**: Uncle proofs verify with only headers, merkle paths, and PoW targets, without re-executing WASM. Full block validation is not stateless: `accept_block` runs structural/uncle checks, proof-of-token-balance, L2 witness verification, host reward checks, and `execute_block` WASM re-execution before `connect_block` commits.
4. **Overlay-backed writes**: canonical calls share one `SledTreeOverlay`
   (`execution.rs:241-245`) and commit atomically; there is no per-call private overlay.
5. **Isolated**: Can run 5-node localnet harness with full consensus without the full validator stack.

Example test harness behavior:
```rust
// Run the Level 1 pipeline tests (deterministic, no network)
cargo test -p dwowd test_pipeline

// Run Level 3 multi-node Docker testnet
./contrib/docker/darkwow-testnet/test_pipeline.sh --mode native

// Run full mining + contract test suite
./contrib/docker/darkwow-testnet/test-contracts.sh
```

### Comparison to Upstream Consensus

| Aspect | Upstream (Fork/Overlay) | This Fork (Uncle Merkle) |
|--------|----------------------|----------------------|
| State management | Overlay + diffs + rollback | Plain sled |
| Fork resolution | Implicit competition | Explicit uncle reference |
| Mining risk | All-or-nothing | Bounded partial reward |
| Verification | Heavy WASM + sled lookups | Merkle proof only |
| Determinism | Non-deterministic in time | Fully deterministic |
| Testing | Flaky, timing-dependent | Deterministic, isolated |
| Complexity | High | Low |

## Fork Choice Rule

The linear blockchain uses **heaviest-chain fork selection**: the valid chain
with the most accumulated work SHALL win. Cumulative work is tracked in
`PoWConsensus::accumulated_work` (u128, persisted to sled) and computed per
block as `u32::MAX / target` (the standard Bitcoin chainwork formula).

**Production pattern:** Bitcoin chainwork (`chain_work = 2^32 / target`),
accumulated across the chain. The heaviest valid chain wins.

```
Rule: The valid chain with the highest accumulated work wins.
      A competing chain with strictly more accumulated work at the
      fork height triggers a reorg (1-deep on the broadcast path,
      general-depth on the sync path).
      At equal accumulated work the canonical chain is retained and
      the competing block is stored as an uncle.
```

### Reorg Depth

The **broadcast-path** reorg (a node at the tip receiving a competing block) SHALL be
**1-deep**. A reorg is triggered when a block extends a stored competing (uncle) block at the
fork height and the resulting competing chain carries strictly more accumulated work than the
canonical chain:

1. **Detect** — the uncle-chain-extension path recognizes that
   `block.header.previous` points at a competing block at the fork height.
2. **Compare work** — `uncle_work = accumulated_work − work(canonical_H) +
   work(competing_H) + work(new_{H+1})` versus `canonical_work =
   accumulated_work(H)`. Reorg only if `uncle_work > canonical_work`
   (strictly greater); at equal work the block is stored as competing/uncle
   (`ReorgSignal::Lighter`).
3. **Disconnect** — the displaced canonical block at the fork height is
   reversed in a cross-tree sled transaction, rolling the cumulative supply
   commitment singletons back to `S_{fork_point}`.
4. **Connect** — the competing block at the fork height is applied via
   `accept_block` (WASM executed, cumulative supply chain updated), then the
   extension block.

This follows Bitcoin's `DisconnectBlock`/`ConnectBlock` pattern. The
`HeightDiscontinuity` guard (`block_height > current_height + 1` rejected)
bounds the broadcast path to a single block ahead of the tip, which makes the
reorg 1-deep.

A distinct **sync-path reorg** — a node that has fallen behind and re-syncs onto a heavier
chain — MAY be **general-depth**: `reorg_to_heavier_chain` walks back to the common ancestor
(each ancestor fetched from the peer via `request_blocks(cursor, 1)` and PoW-validated per step)
and `activate_best_chain` disconnects from the tip down to `fork_point + 1`. That mechanism is
specified in [sync-protocol.md §19](../sync-protocol.md).

The sync-path walk is bounded: **`MAX_REORG_DEPTH = 100` blocks**
(`bin/dwowd/src/task/consensus_linear.rs`), modeled on Bitcoin Core's `-maxreorg`.
A walk exceeding the bound aborts the reorg.

### Implications

- **Single parent pointer**: Each block SHALL reference exactly one parent via
  `header.previous` (a `blake3::Hash`). No DAG, no multiple parents.
- **1-deep reorg**: A competing chain with more accumulated work replaces the
  canonical block at the fork height. Depth is bounded to 1 by the height-gap
  check.
- **Equal work retains the canonical chain**: At the same height, both
  competing and canonical blocks target the same `get_next_work_required(H)`
  value, so their `chain_work()` is identical. A competing block at equal work
  is stored as an uncle (`ReorgSignal::Lighter`) — the canonical chain is never
  displaced without strictly more accumulated work.
- **Finality guard**: An anchored canonical block **SHALL NOT** be displaced by
  reorg. The check runs inside `detect_reorg`, before the work comparison, and it
  reads **Caribina (Arweave)** anchors:
  `finality_config.should_enforce(header.finality_flags) && caribina::verify_anchor_proof(&header)`.

  *Corrected 2026-10-11 (`F-315`).* This bullet read "Caribina (Arweave) **or
  Monero** finality anchors active", and **Monero does not participate**:
  `header.anchor_monero_hash` is a field the header carries that no finality path
  reads, so a block anchored only on Monero is displaceable. Both call sites of the
  guard are the same predicate by construction, so this is not a second check someone
  forgot to write — it is a second *source* the predicate never had. What covers the
  Monero half is `OBL-C67` and `OBL-C80`, which are about the anchor's derivation and
  the default configuration's stance rather than about this guard; the doc says so
  here instead of implying a source the guard does not consult.

### Relationship to Uncle Merkle

Uncle Merkle provides **economic mitigation**: a miner who loses the fork race
at height N can still earn a partial pin reward as an uncle at height N+1. This
eliminates the all-or-nothing incentive for fork hiding. It does NOT substitute
for correct fork selection — a miner with less hashpower who propagates blocks
faster could otherwise control the canonical chain if fork selection ignored
accumulated work. Cumulative-work fork selection SHALL close this gap while
preserving the uncle reward mechanism for the common case of simultaneous block
production.

### Why 1-Deep Cumulative-Work Fork Choice

The 1-deep bound is a deliberate engineering choice:

1. **Bounded by the height-gap check**: The `HeightDiscontinuity` guard limits
   competing chains to at most 1 block ahead of the canonical tip, making the
   1-deep bound a property of the architecture.
2. **Anchored finality prevents deep reorgs**: a verified Caribina (Arweave) anchor makes a
   reorg past the anchored block refuse (`chain_state.rs:1825-1829`). The Monero anchor is
   **not** an enforced finality source — its fields are never written and
   `verify_monero_anchor` has no production caller. The 1-deep window covers unanchored
   blocks awaiting finality confirmation.
3. **Uncle Merkle handles the common case**: Simultaneous blocks at the same
   height earn uncle rewards without reorg. Cumulative-work fork selection only
   activates when one chain has objectively more work.
4. **Deterministic and testable**: A single-block displacement is simple to
   reason about and to reverse atomically.

Source: [`src/linear/src/consensus.rs`](../../../../src/linear/src/consensus.rs),
[`src/linear/src/chain_state.rs`](../../../../src/linear/src/chain_state.rs),
[`bin/dwowd/src/block_acceptor.rs`](../../../../bin/dwowd/src/block_acceptor.rs).

## Target Adjustment Algorithm

The Proof-of-Work target adjusts each time a block is inserted using a
**proportional controller** with a sliding window and ±10% single-step clamp.

Source: [`src/linear/src/consensus.rs`](../../../../src/linear/src/consensus.rs).

### Parameters

| Parameter | Value | Description |
|-----------|-------|-------------|
| `target_block_time` | 120 seconds | Desired interval between blocks |
| `TIMESTAMP_WINDOW` | 20 | Max timestamps stored (sliding window) |
| Clamp ratio | ±10% | Max single-step target change |
| Ratio bounds | [0.5, 2.0] | Prevents divergence under extreme hashrate changes |
| `min_target` | 1 | Hardest possible target |
| `max_target` | u32::MAX | Easiest possible target |

### Algorithm

1. **Record timestamp**: `record_block(timestamp)` pushes the new block's
   timestamp into the sliding window (max 20 entries, oldest evicted first).

2. **Compute average interval**: Take the last `n = min(timestamps.len(), 10)`
   timestamps in the window, sum the `n - 1` intervals between consecutive
   entries, and divide by `n - 1`.

3. **Compute ratio**: `ratio = target_block_time / avg_interval` clamped to
   `[0.5, 2.0]`.
   - `ratio > 1.0`: blocks are arriving **too fast** → target decreases (harder)
   - `ratio < 1.0`: blocks are arriving **too slow** → target increases (easier)

4. **Apply clamp**: `adjustment = 1.0 ± min(|ratio - 1.0|, 0.10)`.
   The adjustment is bounded to `[0.90, 1.10]`.

5. **Apply adjustment**: `new_target = old_target / adjustment`, clamped to
   `[min_target, max_target]`.

### Formula

```
n = min(timestamps.len(), 10)                 # number of timestamps, not intervals
avg_interval = total_interval(last n timestamps) / (n - 1)
ratio = clamp(target_block_time / avg_interval, 0.5, 2.0)
delta = clamp(ratio - 1.0, -0.10, +0.10)
new_target = clamp(target / (1.0 + delta), min_target, max_target)
```

### Edge Cases

- **Genesis / first block**: `timestamps.len() < 2` → no adjustment, target
  remains at `initial_target`.
- **Instant blocks** (`avg_interval == 0`, i.e. every interval in the window is zero): the adjustment
  is **abandoned** — the target is returned unchanged (`src/linear/src/consensus.rs:252-257`). This
  bullet described the removed behaviour until 2026-10-12: "ratio clamped to 0.9 (maximum difficulty
  increase of 10%)" — and that clamp was not merely stale, it had the **sign wrong**, easing the
  target ~11% where its own comment claimed to harden it. `OBL-C37` is the row; both routes out of
  the branch are shut, and this description was the last one open (`F-352`).
- **Window not full** (`< 20 timestamps`): Uses the last up to 10 timestamps
  from the available window, yielding at most 9 intervals.

### Conventional Difficulty

The target is a 32-bit value where `hash_u32 <= target` is valid. Higher
target = easier mining. Conventional difficulty (higher = harder) is derived:

```
difficulty = u32::MAX / target
```

### Configuration

```toml
[network_config."darkwow-testnet".net.pow]
target_block_time = 120       # seconds
initial_target = 268435455    # 0x0FFFFFFF, ~16 hashes expected per block
min_target = 1                # hardest possible
max_target = 4294967295       # u32::MAX, easiest possible
```

The default `initial_target` is **`0x0FFFFFFF` = 268435455**, which makes the first few blocks easy to
mine: about **1 in 16** hashes passes. This said `0x00FFFFFF` (~1/256) until 2026-10-12 (`F-353`) —
one fewer `F` than the config, and the file's own table a few lines above gives `0x0FFFFFFF` with
`~16 hashes expected per block`. The two disagreed by a factor of sixteen, and the table was right.

## Finality Layers

DarkWow supports modular finality on top of PoW consensus. Three modes
control how nodes handle finality anchors.

Source: [`src/linear/src/finality.rs`](../../../../src/linear/src/finality.rs).

### Modes

| Mode | Behavior | Use Case |
|------|----------|----------|
| **Native** | Trust PoW only. Ignore all anchors. | Pure PoW chains, development |
| **Always** | Enforce anchors on all blocks that carry them. | Production (default) |
| **Signaled** | Only enforce when a block's `finality_flags` has `FINALITY_SIGNALED` set. | Gradual rollout |

### Flag Bits

Block header field `finality_flags` (u8) — **it has no offset in the mining blob**,
because it is excluded from it. *Corrected 2026-10-11 (`F-319`)*: this read "at offset
145", and no serializer produces that number. `block.rs`'s `to_mining_blob` documents
the exclusion and its reason — `anchor_tx_id`, `caribina_anchor`, `anchor_monero_height`,
`anchor_monero_hash` and `finality_flags` are all set *after* PoW is found, so the mining
hash does not cover them; the paragraph below is the one that already said so.

| Bit | Constant | Meaning |
|-----|----------|---------|
| 0x01 | `FINALITY_CARIBNIA` | Block carries a Caribina (Arweave) anchor |
| 0x02 | `FINALITY_MONERO` | Block carries a Monero (p2pool) anchor |
| 0x04 | `FINALITY_SIGNALED` | Block requires finality enforcement |

These bits are ORed together by the miner (`FinalityConfig::mine_flags`), but they are **outside the
mining blob** and no verifier consults them in the default `Always` mode, so a relaying peer sets them
freely (`OBL-C64`). The `0x01` constant is spelled `CARIBNIA` — two letters transposed — at
`src/linear/src/finality.rs:54`.

### Caribina (Arweave) Anchoring

**Status: anchoring and verification are both live and wired (2026-09-22).** When Caribina is enabled
(`caribina_enabled: true`) and mode is not Native, the miner commits a fresh per-block Ed25519 public key
into the block's **mined region** (`header.anchor_owner`), signs an ANS-104 DataItem binding
`anchor_commitment(header)`, attaches it to the block (`header.caribina_anchor`) **before** acceptance,
and publishes it to Arweave asynchronously. Publication is best-effort: if Arweave or turbo is
unavailable the block keeps its finality and loses only the external anchor, which is logged as a
degradation.

Verification is `src/linear/src/caribina/verify.rs::verify_anchor_proof` — **pure and local**, so both
enforcement sites call it. It checks the signature, that the signer is the committed `anchor_owner`, and
that the payload binds this block's commitment, height and timestamp. The gateway-fetch path
(`verify_anchor`) remains the opt-in live-conformance arm rather than a consensus input. See `OBL-C63`
(closed) and `OBL-C66` (settlement accepted-with-reason).

### Monero (p2pool) Anchoring

**Status: merge mining is implemented and live; this anchoring gadget has never been in effect, and the
Monero block's own proof-of-work is not checked anywhere.** The design anchors a DarkWow block to a Monero
block via p2pool merge mining, storing the Monero block height and hash in `header.anchor_monero_height`
and `header.anchor_monero_hash`. **Production never writes either field** — and two of the three things
the design assumed are not derivable at all: the Monero `BlockHeader` carries no height and no difficulty,
so neither the height nor a locally-checked PoW can come from the proof. The real Monero data does travel,
as `PowSource::Monero(MoneroPowData)`; the anchor fields are a separate, unauthenticated claim about the
same thing. See `OBL-C67` — which also records that this is a **block-minting** hole, not only a finality
one, because the three receipts prove coinbase-inclusion in *some serialized* block and merge-mined blocks
skip native PoW entirely.

**Admission today:** a merge-mined block with no `monerod_url` configured is **refused**
unless the operator explicitly sets `accept_unverified_merge_blocks = true`
(`block_acceptor.rs:298-312`; the setting defaults false). The opt-out is the only way to
admit one, and it logs a warning naming the unchecked PoW.

`verify_monero_anchor` supports two modes, and neither is called by anything outside its own tests:
- **Lightweight plausibility** (default): accepts any block with non-zero
  anchor fields up to `MAX_PLAUSIBLE_MONERO_HEIGHT` (5M blocks).
- **Full monerod verification**: queries a monerod JSON-RPC endpoint to verify
  the anchor hash matches the actual Monero block and that sufficient
  confirmations have elapsed. Requires `--monerod-rpc-url` to be set.

### Configuration

```toml
[network_config."darkwow-testnet".finality]
mode = "always"               # "always" | "native" | "signaled"
caribina_enabled = true       # Enable Arweave anchoring
monero_enabled = false        # Enable Monero anchoring (requires p2pool)
monero_min_confirmations = 3  # Monero confirmations before finality
monerod_url = "http://127.0.0.1:18081/json_rpc"  # monerod JSON-RPC endpoint (optional)
```

CLI overrides: `--finality-mode native|always|signaled`,
`--finality-disable-caribina`, `--finality-enable-monero`,
`--monero-min-confirmations <N>`, `--monerod-rpc-url <URL>`.

### How Anchoring Provides Finality

1. Miner produces a block with PoW, having already committed a fresh `anchor_owner` into the mined region
2. The miner signs an ANS-104 DataItem binding `anchor_commitment(header)`, its height and its timestamp
3. The signed DataItem is attached to the block as `header.caribina_anchor`, **before** acceptance
4. Every node recomputes `verify_anchor_proof(header)` — locally — and a block carrying a verified proof
   is treated as **final**
5. Any fork that conflicts with it is rejected by nodes running `mode = Always`
6. Publication to Arweave happens afterwards, asynchronously, and is not what confers finality

**What is established, and what is not.** Displacing an anchored block requires producing a different
block whose committed `anchor_owner` is the same, or a proof under that same committed key binding the
same commitment — i.e. it requires either a collision in the commitment or the block author's secret key
— because `anchor_owner` is inside the proof-of-work preimage and the DataItem's signer is compared to it.
That is a property of the code, and it is proved by the controls named under `OBL-C63`.

What is **not** established is that the Arweave block containing the DataItem has *settled*. Settlement
is not checked and cannot be: it lives on another chain, and consensus must be a pure function of local
data. The claim "to reorganize a finalized block an attacker would need to reorganize Arweave" is
therefore not the shape of the property — the guard requires no such thing. The honest statement is that
the anchor proves *publication*, permanently attributably (the adversary in scope cannot delete a
DataItem), and that settlement depth is Arweave's business. `OBL-C66` records this as accepted-with-reason
rather than open, so the gap between "settled" and "published" is stated rather than implied.

## Current State (July 2026)

Uncle Merkle consensus is the only active consensus mechanism. The network name
in `dwowd_config.toml` determines configuration at startup (network selection in
`bin/dwowd/src/main.rs`):

| Network | Consensus | Location | Status |
|---------|-----------|----------|--------|
| `darkwow-devnet` | Uncle Merkle (linear) | `src/linear/` | Local devnet — fast iteration |
| `darkwow-testnet` | Uncle Merkle (linear) | `src/linear/` | Public testnet — mining, contracts, merge mining |

WASM contract execution during block validation is fully implemented — canonical
and uncle transactions are executed via `src/linear/src/execution.rs` with
deterministic diff merging. Pure validation functions live in
`src/linear/src/validation.rs`.

## Type-Level Enforcement

The consensus implementation SHALL use Rust's type system to make invalid states
unrepresentable. This section specifies the four mechanisms and their application
to consensus safety. The formal specification is `type-system.md` (§2.3, §4.1,
§5.1, §7, §9.3).

### Nominal Outcome Enums

Functions that can produce semantically different consensus outcomes SHALL
return a nominal enum. `Result<()>` SHALL NOT be used where the `Ok` variant
collapses multiple states.

**Applied:** `BlockConnectOutcome` at `src/linear/src/chain_state.rs` replaces
`Result<()>` with **four** variants: `CanonicalExtension{new_height}`,
`CompetingStored`, `UncleExtended`, `AlreadyKnown`. Every caller MUST match all
four — the compiler rejects any code path that calls `mark_mined` on a
non-canonical block. (This said "five" and then listed four, until 2026-10-12 —
`F-354`. The enum is `src/linear/src/chain_state.rs:65-75`, and the count is the
listing's, not the sentence's.) Reorg detection is separate and pre-connect: `detect_reorg`
returns `ReorgSignal::{Heavier{fork_height, competing_block}, Lighter, None}`.
This prevents HAZID H-H7 (mempool transaction loss on competing blocks) and
H-H8 (competing block permanent loss) at the type level — no runtime check, no
convention, no code review can override the compiler's exhaustive match
enforcement.

### Typed State Machines

Consensus state machines crossing module boundaries SHALL be typed enums
with explicit variants. Raw integer constants (`pub const X: u8 = N`) with
manual `AtomicU8::load`/`store` SHALL NOT implement a distributed state
machine.

**Applied:** `SyncState` at `bin/dwowd/src/lib.rs` is a `#[repr(u8)]` enum
with exactly two states — `CaughtUp = 2` and `Behind = 3` — accessed through
the single `SyncState::load(&AtomicU8)` accessor. The sync task stores
`CaughtUp` only when the mining gate passes (`caught_up && (authority ||
has_peers)`), `Behind` otherwise; the miner SHALL check `SyncState::CaughtUp`
before producing blocks. This prevents premature mining on stale tips
(HAZOP F1, HAZID H-M12).

### Authority Marker Types

Consensus authority SHALL be represented by nominal marker types, not bare
booleans. A `bool` carries no proof of key possession, no type-level
distinction from any other `bool`, and no compiler enforcement.

**Applied:** `GenesisAuthority` at `bin/dwowd/src/task/consensus_linear.rs`
replaces `genesis_authority: bool` with a zero-sized marker type.
`GenesisAuthority::new()` is infallible — possession is witnessed at the type
level; the marker is constructed only on the `CREATE_GENESIS` path
(`bin/dwowd/src/main.rs` parses the env flag, and only the genesis role sets
it). The mining gate treats authority as one input among others —
`mine = caught_up && (authority || !sync_peers.is_empty())` — and the marker
SHALL NOT gate consensus-critical paths beyond mining authorization.
Implements `ExhibitsBarb { &[Mine] }` — the `↓mine` barb is witnessed at
compile time.

### Nominal Consensus Scalars

Every consensus quantity (height, reward, target, gas, supply) SHALL be a
distinct nominal type. The compiler SHALL reject `expected_reward(height)`
where a `BlockHeight` is passed to a `BlockReward` parameter. A bare `as`
cast on any consensus quantity SHALL NOT pass review.

**Applied:** `BlockHeight(u64)` at `src/sdk/src/blockchain.rs` is the
canonical nominal consensus scalar. `BlockReward(u64)`, `BlockTarget(u32)`,
and `BlockCharge(u64)` (same file) follow the same `#[repr(transparent)]`
pattern — named constructors, no `From<u64>`, manual serde, dwow-serial
transparent encoding. The block-capacity charge domain is fee-spec.md
§12.4.5.

## PoWRewardV1 Nullifier Claim — Single-Path Coinbase

### Rationale

Every other native token operation (FeeV3, BurnV1, SpendV1, TransferV1) follows
the o-cap pattern: commit to a commitment, prove knowledge of the secret, publish a
nullifier to exercise the capability. The block reward (coinbase) is no different.
The miner who finds a valid PoW gains the capability to claim the reward by
publishing a nullifier against the PoWRewardV1 commitment.

This replaces the dual-path architecture where the coinbase reward flowed through
two mechanisms simultaneously. The single path is:

```
PoW valid → miner derives sk_H → miner computes C + nf (plaintext — no ZK) →
miner publishes block with PoWRewardV1 at transactions[0].contract_calls[0] →
validators verify nf against the host nullifier set → reward claimed
```

### Consensus Rule (7-Phase Validation)

Every validator MUST verify the following before accepting a block. Phases run
in order — cheapest check first, fail fast. Phase failures SHALL produce typed
error barbs per [type-system.md §4](../type-system.md): `↓bad-proof` (ZK/signature/
structural), `↓bad-nullifier` (duplicate nullifier), `↓db-fail` (state corruption).

```
Phase 0 — Structural (validate_block_structure):
  0.1 Block has >= 1 transaction
  0.2 transactions[0].contract_calls[0] is PoWRewardV1 (contract_id == NATIVE_TOKEN, data[0] == 0x05)
  0.3 Exactly one PoWRewardV1 call in block
  0.4 Coinbase nullifier is non-zero
  0.5 FeeCollectV1 structural rules (consensus-coinbase.md §3.15):
      at most one native-token FeeCollectV1 call (data[0] == 0x06);
      present iff the block has at least one native-token FeeV3 call
        (0x08 with valid minimum call-data length, selector + >= 444 bytes);
      must be the final transaction

Phase 1 — PoW:
  RandomX(to_mining_blob())[0..4] as u32 LE <= block.header.target

Phase 2 — Chain Continuity:
  block.header.height == chain_tip.height + 1
  block.header.previous == hash(chain_tip)

Phase 3 — Nullifier + Coinbase Verification:
  3.1 Extract nf from PoWRewardV1 call data (plaintext)
  3.2 nf NOT IN host nullifier set (duplicate claim = reject)
  3.3 nf is non-zero (Phase 0.4 and pow_reward_v1) and not in the host nullifier
      set — no code verifies nf == poseidon_hash(sk_H, C); sk_H is private to the
      miner, so that relation is an unmet gap if it is required
  3.4 reward: pow_reward_v1 requires pr.input.value == expected_reward(H); the host
      requires header.total_reward == expected_reward(H) - Σ accepted pin_confirmed,
      and effective_value + total_pin == input.value
  3.5 FeeCollectV1 is plaintext — no witness verification
      (L2: decode_and_reconcile + verify_core_tx_with_tables; the core tx
      carries one empty proof slot per metadata call)

Phase 4 — WASM Execution:
  execute pow_reward_v1 (0x05) — verifies nullifier, commitment uniqueness, cumulative supply chain

Phase 5 — Transactions:
  Execute remaining transactions (fees, transfers, burns, spends) sequentially
  in block order — see Execution Ordering & Atomicity Layers below.
  fee_collect_v1 (0x06) executes LAST: verifies total against fees_db[H]
  accumulated by this block's FeeV3 (0x08) calls, closes the commitment merkle tree.

Phase 6 — Nullifier Set Update:
  Insert nf into the host nullifier set as first entry for this block
  Insert remaining nullifiers from spends (incl. the fee-collect nullifier)
  (nullifier_root is RESERVED — nothing compares it; see below)

Phase 7 — Atomic Commit:
  Commit block, contracts overlay, supply chain, commitments, nullifiers in single sled transaction
```

**Phase 0.5 checks fee-call presence, not fee values.** `validate_block_structure`
counts native-token FeeV3 calls (`as_mass_balance_fee_v3().is_some()`, which
requires selector `0x08` and at least 444 bytes) and matches call counts and
positions; it never decodes `FeeParamsV3` fees or adds them, so a present zero-fee
FeeV3 call still requires a FeeCollectV1 structurally. Fee-value decoding and
summation occur in the FeeV3/FeeCollectV1 execution path: FeeV3 accumulates fees
with plain `u64` addition in the contract entrypoint (`current + fee_val.fee.get()`),
and FeeCollectV1 compares `total_fees` against `fees_db[H]`. No checked-add overflow
rejection exists at this phase.

**Ordering gap (open).** The ordered-phase requirement above is normative, but
current `accept_block_locked` does not meet the full Phase 2/3/6 ordering. It runs
Phase 0 structure, uncle validation, proof-of-token-balance, Stage-1 PoW, L2 witness
verification, host reward/coinbase/uncle-note checks, and then `execute_block` WASM;
only inside `connect_block` does it run `check_block_header` (height continuity,
previous hash, merkle root, and Stage-2 target), timestamp validation,
finality-conflict check, declared-nullifier reconciliation/replay gate, and coinbase
maturity. Phase 0 structure and Stage-1 PoW do precede WASM, and Phase 4/5 execution
and Phase 7 commit are ordered, but expensive L2 verification and WASM execution run
before those Phase 2/3/6 checks.

**Phase 6's `nullifier_root` line is not implemented, and Phase 6 as written
overstates what this phase does.** *Restated 2026-10-11 (`F-314`).* The block
header's `nullifier_root` is **RESERVED**: it is `[0u8; 32]` at every construction
site (`src/linear/src/block.rs`, and the two validation fixtures), and its own field
documentation says so. It does occupy the PoW preimage (`block.rs` assembles it into
the blob at offset 195..227), so it is *covered* by the block hash — but nothing
compares it against anything, and the site this table used to cite for the check
(`chain_state.rs:906-915`) does not mention the field at all. What Phase 6 does
implement is the first two lines: the coinbase nullifier is inserted first for the
block, then the spends' nullifiers, then the whole set commits atomically in Phase 7.

**What the old wording carried, and what now covers it**: the claim that a block's
declared nullifier set root is verified against the nullifier set the block actually
wrote. *Nothing covers it.* The field is a reserved slot a future version can
populate, and populating it is a deliberate consensus change — it moves the mining
preimage, exactly as `commitment_merkle_root`'s documentation says of its own
neighbour — never a silent one. Until then a node has no header-level commitment to
check its nullifier set against. Recorded as `OBL-C225`.

### Declared Nullifier Set Reconciliation (`OBL-C146`)

*Normative. Added 2026-10-20.*

`Transaction.nullifiers` is caller-supplied. The replay gate above,
`check_coinbase_maturity`, and the mempool double-spend filter all read that
field. A declaration is not evidence of a spend, and nothing bound it to the
transaction's calls: a transaction could declare `[]` while its L1 call spent
mature coinbase value, bypassing both the maturity rule and the mempool
filter.

Every validator SHALL derive the nullifier set that the transaction's L1 calls
spend, from the same call params their proofs bind, and SHALL reject the
transaction unless the declared set matches:

- If **every** call in the transaction is an L1 call (NativeToken,
  PromissoryNote, Purse, Box), the declared set MUST **equal** the derived
  set — no omissions and no extras.
- If the transaction contains a call to any other contract, the derived L1
  set MUST be a **subset** of the declared set. The non-L1 contract owns the
  nullifiers of its own calls; this rule does not establish their consequence
  and does not pretend to.

The derivation is `derive_l1_nullifiers` / `reconcile_declared` in
`src/linear/src/nullifiers.rs`, run by `connect_block` before the replay gate
reads the declaration. An unknown selector on an L1 contract SHALL be an error
rather than an empty set: a declaration cannot be checked against a call the
derivation does not understand. An L1 call that spends nothing (mint,
PoWRewardV1, FeeCollectV1, initialize, balance, register_type, issue) derives
no nullifier.

Two transactions are generated by the block rather than by a spender, and
their declared nullifier is a creation marker (a kind-0 claim), not a spend:
the **coinbase** and the block-closing **FeeCollectV1** plate. They are
excluded from the declared-set comparison; the replay gate still reads their
declarations.

The exclusion is not a hole: a claim transaction SHALL spend nothing, so its
L1 calls are derived like any other transaction's and MUST produce an empty
set. A spend call smuggled into a claim transaction is refused rather than
skipped with the claim, and a non-claim transaction at index 0 is reconciled
like every other one. Coinbase detection is the shared
`is_pow_reward_coinbase_tx` classifier (transaction 0, first call NativeToken
PoWRewardV1 `0x05`), the same one `check_coinbase_maturity` uses; the fee
plate uses `is_fee_collect_tx` (first call NativeToken FeeCollectV1 `0x06`).

The mempool SHALL apply the same derivation and reconciliation before adding a
transaction, so a node never relays or mines a transaction the chain rejects
at connect time.

**Barb:** `↓bad-nullifier` — the transaction declares a set its calls do not
spend.

**Controls:** a transaction whose L1 call spends a mature coinbase nullifier
but whose declaration is empty MUST be rejected at `connect_block`; a
transaction whose declaration carries an extra nullifier MUST be rejected;
and an all-L1 transaction with an exact declaration MUST be accepted.

### Execution Ordering & Atomicity Layers

*Normative. Defined with FeeCollectV1 (consensus-coinbase.md §3).*

Canonical contract calls SHALL execute **sequentially in block order**
(transaction order, then call order within each transaction) against a
**single shared sled overlay**. Call N SHALL observe all state written by
calls 1..N-1 of the same block. Any contract logic that reads state written
by a sibling call in the same block (e.g. `fee_collect_v1` reading
`fees_db[H]` accumulated by this block's FeeV3 (0x08) calls) depends on exactly
this guarantee and MUST cite this section.

Block state integrity is enforced at three nested atomicity layers:

| Layer | Scope | Mechanism | Integrity check |
|-------|-------|-----------|-----------------|
| 1. Transaction atomicity | one contract call | per-call `checkpoint()` / `revert_to_checkpoint()` on the shared overlay | a failing call leaves zero writes |
| 2. Merkle-tree atomicity | all canonical calls, block order | one shared `SledTreeOverlay` — call N sees calls 1..N-1 | **the fee release check**: PoWRewardV1 opens the commitment merkle tree at transactions[0]; FeeCollectV1 closes it at transactions[last] — its entrypoint check `total_fees == fees_db[H]` passes iff every FeeV3 (0x08) in the block executed and is visible |
| 3. Block-commit atomicity | whole block | single sled cross-tree transaction in `connect_block` (blocks, uncles, contracts, consensus, commitments, nullifiers, supply chain) | all-or-nothing block application |

**Failure semantics (strict):** any failed canonical call SHALL reject the
block. A valid miner never includes failing transactions — mempool admission
verifies every transaction's witness before acceptance, and the miner
re-executes at block assembly. Tolerating failed canonical calls would let
a malicious miner include garbage that diverges validator state.

**Uncle calls** remain isolated: they were mined against pre-block state and
execute against independent overlay clones, merged after canonical execution
with canonical-wins semantics (`remove_diff`). Uncle call failures are
tolerated (best-effort). Uncle-vs-uncle duplicate key writes reject the block
(non-deterministic merge order otherwise).

**Double-spend detection:** with sequential visibility, the second spend of
a commitment within a block fails directly at the entrypoint's nullifier check
(it sees the first call's nullifier write). Same-block double-write conflict
rejection is retained for uncle-vs-uncle merges and Deployooor deployments.

**Consensus impact:** sequential visibility makes a coinbase plus any
coin-creating user transaction in one block minable (both write state within
the block). Deployed networks MUST restart from a fresh genesis (`--fresh`);
no mainnet exists.

## Storage Backend Determinism and Nullifier Replay Hardening

The sled storage backend is a consensus-critical component. Every node must
reach identical state after processing the same block. Three structural
defects were identified and remediated in the backend — any one of them would
have caused non-deterministic block validation and required a hard fork to
fix post-launch. This section documents the fixes and the principles they
establish for future contract and backend development.

### SMT/Sled Key Namespace Divergence

The Sparse Merkle Tree (SMT) adapter (`SimpleDbStorage`, `smt.rs`) and
contract application code share the same underlying sled tree, but use
**disjoint key namespaces**:

| Layer | Key Format | Example |
|-------|-----------|---------|
| SMT internal nodes | `BigUint::to_bytes_le()` | Position 0 → `[0x00]`, position 5 → `[0x05]` |
| Contract nullifiers | `nullifier.to_bytes()` | 32-byte Poseidon hash |
| Contract commitments | `commitment.to_bytes()` | 32-byte Poseidon hash |

Because these key formats never overlap, an SMT read (`smt.get_leaf()`) can
**never** observe a `db_set` write — they inhabit different key universes
within the same sled tree. Every contract that used the SMT for nullifier
reads while writing nullifiers via `db_set` had a structurally inoperative
replay check. The SMT layer provided no security benefit for boolean
"spent/not-spent" markers while adding gas cost proportional to tree depth
(Poseidon hashing across 32 levels).

**Fix:** All 6 nullifier read sites in the native token contract were migrated
from `smt.get_leaf()` to `db_contains_key()` — matching the write path. The SMT
is retained only in `promissory_note`, which uses it consistently (both reads
and writes go through the SMT). All other contracts already used
`db_contains_key` for nullifier reads and benefit from the fix without change.

### Empty-Value-as-Absent Defect

The sled backend (`execution.rs`, `SledTreeOverlay`) inherited a design choice
from upstream where `db_remove` writes an empty value (`&[]`) as a deletion
tombstone. Three code paths treated empty values as semantically equivalent
to "key absent":

| Method | Line | Logic | Defect |
|--------|------|-------|--------|
| `db_get` (overlay) | `execution.rs` | `if iv.is_empty() { return Ok(None); }` | Present-but-empty = absent |
| `db_get` (committed) | `execution.rs` | `if data.is_empty() { Ok(None) }` | Present-but-empty = absent |
| `db_contains_key` (overlay) | `execution.rs` | `Ok(Some(iv)) => Ok(!iv.is_empty())` | Returns `false` for present-but-empty |
| `db_contains_key` (committed) | `execution.rs` | `Ok(!data.is_empty())` | Returns `false` for present-but-empty |

Since every contract wrote nullifier markers via `db_set(key, &[])`,
every `db_contains_key` check silently returned `false`. Nullifier replay
protection was structurally bypassed in 13 contracts. The nullifier was
written to sled and could be found by `query_contract_state` (a direct
sled lookup bypassing the overlay), but the WASM exec path — which gates
block acceptance — always saw "not spent."

**What actually protects a spent nullifier.** The host does **not** carry a three-state
presence sentinel: `db_get` returns `None` for an empty value, `db_remove` writes `&[]`, and
`db_contains_key` is `!value.is_empty()` (`execution.rs:1185-1218`). Replay protection
therefore depends on the writer storing a non-empty marker. `db_mark_spent` writes `&[1]`
(`sdk/wasm/db.rs:185`), which is what native_token's nullifiers do; a contract that writes
`&[]` to mean "spent" is not protected by the host. This section previously described a
sentinel design that is not in the execution path.

### SMT Namespace Isolation

With sentinels in place, SMT internal nodes and contract markers share the
same sled tree without collision risk — but the cohabitation is implicit.
A future change to SMT depth or key derivation could introduce collisions.
Two guards were added to `SimpleDbStorage`:

1. **Namespace prefix:** All SMT keys are prefixed with `0x01`, guaranteeing
   no collision with contract application keys (which are 32-byte hashes
   never beginning with `0x01`).
2. **Length guard:** `db_get` values that are not exactly 32 bytes are
   rejected with a logged error instead of panicking in `copy_from_slice`.
   This is defense-in-depth against corrupt or misplaced data.

### Principles Established

1. **Write what you read.** If a contract writes nullifiers via `db_set`,
   it must read them via `db_contains_key` or `db_get` — not through a
   different storage abstraction with its own key namespace.
2. **Empty is not absent.** The storage backend must distinguish "key was
   never written" from "key was written with an empty marker value."
   Sentinels at the storage boundary enforce this without contract changes.
3. **Isolate namespaces explicitly.** Shared trees must use explicit
   prefixes to prevent cross-abstraction key collisions.
4. **Guard against bad data.** Every `copy_from_slice` that assumes a
   fixed-width format must verify the input length first. A consensus
   crash in one contract's SMT must not be triggerable by another
   contract's application data.

### Miner Obligation

At height H, with declared identity secret `sk_owner`:

```
sk_H = derive_instance(sk_owner, NATIVE_TOKEN_CONTRACT_ID, H.to_le_bytes())
pk_H = PublicKey::from_secret(sk_H)
C    = poseidon_hash(pk_H.x, pk_H.y, reward, DRKW_ASSET_ID, 0, 0, blind)
nf   = poseidon_hash(sk_H.inner(), C)
vc   = pedersen_commit(reward, value_blind)      # plaintext Pedersen
S_H  = S_{H-1} + vc                               # plaintext Pedersen add
```

PoW rewards are **plaintext** (value is public), so the coinbase needs no ZK
circuit. The miner MUST:
- Use the deterministic per-block key `sk_H` (no random keys — wallet must derive same key)
- Compute `C`, `nf`, `vc`, `S_H` in plaintext Pedersen/poseidon arithmetic
- Include PoWRewardV1 as `transactions[0].contract_calls[0]`
- Publish the nullifier in the plaintext `PoWRewardParamsV1`
- Place the coinbase transaction FIRST (index 0) in the block's transaction list

### Cheat Detection — Sybil/Spoof Rejection

Every deviation from the protocol is detectable at a specific phase.
Error terminology follows [type-system.md §4](../type-system.md):

| Attack | Detection | Phase | Rejection Error Barb |
|--------|-----------|-------|-----------------|
| Wrong nullifier (random bytes) | NOT CHECKED — `pow_reward_v1` checks only non-zero; no code recomputes `nf == poseidon_hash(sk_H, C)` | 3.3 (gap) | — |
| Duplicate nullifier (replay) | nf already in nullifier set | 3.2 | `↓bad-nullifier` |
| Missing nullifier (zero bytes) | Structural check — nf == 0 | 0.4 | `↓bad-proof` |
| Wrong reward amount | Validator compares with expected_reward(H) | 3.4 | `↓bad-proof` |
| Coinbase not at transactions[0] | Structural check | 0.2 | `↓bad-proof` |
| Multiple coinbases | Count check | 0.3 | `↓bad-proof` |
| Random key (not deterministic) | Wallet can't decrypt — nullifier won't match derived key | 3.3 | `↓bad-proof` (wallet-side detection) |

### Wallet Pure Function Integration

The wallet scan reads this deterministically:

```
scan_block : Secrets × Block → BlockScanResult

For transactions[0].contract_calls:
  If cid == NATIVE_TOKEN_CONTRACT_ID and data[0] == 0x05:
    1. Derive sk_H from secrets (same as miner)
    2. AEAD-decrypt the output note
    3. Compute C = poseidon_hash(pk_H.x, pk_H.y, value, ...)
    4. Verify nf == poseidon_hash(sk_H.inner(), C)
    5. Build CapRecord on match
```

Same keys, same chain → identical wallet state. WalletState = f(AccountManager, ChainBlocks).

### Transparency

The coinbase carries no ZK proof — its call data is plaintext and every validator
checks each field arithmetically:

| Field | What It Proves |
|-------------|----------------|
| C (commitment) | Commitment attributes are correctly hashed |
| nf (nullifier) | Miner knows sk_H corresponding to pk_H |
| value_commit.x, value_commit.y | Pedersen commitment to reward value |
| token_commit | Only DRKW_ASSET_ID can be minted |
| S_H.x, S_H.y | Cumulative supply chain is maintained |

All validators see the same fields. Foul play is detectable because every
field is checked in the clear.

## Glossary

| Name                   | Description                                                                            |
|------------------------|----------------------------------------------------------------------------------------|
| Consensus              | Algorithm for reaching blockchain consensus between participating nodes                |
| Node/Validator         | DarkWow daemon participating in the network                                             |
| Lilith Handshake       | Base P2P networking layer — every computer must handshake to participate               |
| Miner                  | Block producer                                                                         |
| Uncle Block            | Block that was mined but not canonical, but referenced by a canonical block            |
| Pin                    | Use-it-or-lose-it reward offer from canonical to uncle chain                            |
| Uncle Merkle           | Merkle tree of uncle blocks referenced by a canonical block                             |
| Block proposal         | Block that has not yet been appended onto the canonical blockchain                     |
| P2P network           | Peer-to-peer network on which nodes communicate with each other                          |
| Confirmation           | State achieved when a block and its contents are appended to the canonical blockchain  |
| Anchor                 | Caribina (Arweave) verified anchor proof providing finality for a DarkWow block; Monero anchor fields are not an enforced finality source |
| Anchoring Finality     | Modular security overlay — finalized blocks cannot be reorganized                      |

See [Uncle Merkle Consensus](uncle_merkle.md) for detailed specification.
See [Caribina Finality](../caribina.md) for the anchoring finality gadget specification.

The original fork/overlay DAG consensus specification has been superseded by the linear blockchain architecture described in this document.
