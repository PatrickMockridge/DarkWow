# OTC Swap Contract

Privacy-preserving peer-to-peer over-the-counter token swap. Two parties atomically
exchange tokens without a centralized exchange — Alice locks her commitments first, then
Bob completes the swap by locking his and releasing both.

## The Problem: Trust in P2P Trading

Direct peer-to-peer token swaps require both parties to trust each other:
- **Alice**: "I'll send you 1000 WCKD if you send me 2000 MLDY"
- **Bob**: "I'll send you 2000 MLDY if you send me 1000 WCKD"
- **Problem**: Whoever sends first risks the other party walking away

Centralized exchanges solve this by custodying both parties' funds, but introduce
privacy violations, counterparty risk, and gatekeeper control.

**What if you could swap tokens atomically with full privacy?**

## Our Solution: Two-Phase Commit Swap

```
┌─────────────────────────────────────────────────────────────────────┐
│                    OTC Swap Contract Flow                            │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   ALICE                                     BOB                       │
│      │                                        │                      │
│      │  1. CreateSwap                         │                      │
│      │     (send_value, recv_value, timeout)   │                      │
│      │     → swap_id shared off-chain          │                      │
│      │────────────────────────────────────────→│                      │
│      │                                        │                      │
│      │  2. FundSwap                           │                      │
│      │     (locks Alice's commitments in contract)   │                      │
│      │     → state: Created → Funded           │                      │
│      │                                        │                      │
│      │                    3. ExecuteSwap      │                      │
│      │                    (locks Bob's commitments, │                      │
│      │                     releases both)     │                      │
│      │                    → state: Funded →   │                      │
│      │                      Executed           │                      │
│      │←──────────────────────────────────────│                      │
│                                                                       │
│   ALICE (fallback)                          BOB                        │
│      │                                        │                      │
│      │  4. CancelSwap (after timeout)          │                      │
│      │     (refunds Alice's commitments)             │                      │
│      │     → state: Funded → Cancelled         │                      │
│      │                                        │                      │
└─────────────────────────────────────────────────────────────────────┘
```

## Trust Model: Two-Phase Commit with Timeout

Alice commits first. Bob completes. Neither can steal from the other:

| Phase | Who Acts | What Happens | Trust Guarantee |
|-------|----------|--------------|-----------------|
| Create | Alice | Proposes swap parameters on-chain | Parameters are binding |
| Fund | Alice | Locks her commitments via child transfer | Bob can verify funds are locked |
| Execute | Bob | Locks his commitments + both released atomically | Atomic — both or neither |
| Cancel | Alice | Refunds after timeout | Alice can always recover |

**Why Alice locks first?** This prevents Bob from being front-run — if Bob locked
first, Alice could see his commitments on-chain and walk away. With Alice locking first,
Bob knows the swap is fully funded before he commits.

## Privacy Properties

| What You Reveal | What Stays Hidden |
|-----------------|-------------------|
| Swap exists (commitment hash) | Token amounts (Pedersen commitments) |
| Execution or cancellation (nullifier) | Which party executed |
| Timeout (block height) | Actual token types (hidden in commitments) |
| Alice and Bob's pubkeys (derived from secrets) | Real identities |

## State Machine

```
┌─────────────────────────────────────────────────────────────────────┐
│                     OTC Swap State Machine                           │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   Created ──[Fund]──> Funded ──[Execute]──> Executed                 │
│      │                   │                                           │
│      │                   └──[Cancel]──> Cancelled (timeout only)      │
│      │                                                                │
│      └──[Cancel]──> Cancelled                                        │
│                                                                       │
└─────────────────────────────────────────────────────────────────────┘
```

| State | Description | Who Can Transition |
|-------|-------------|-------------------|
| **Created** | Alice proposed the swap | Alice → Fund or Cancel |
| **Funded** | Alice locked her commitments | Bob → Execute, Alice → Cancel (after timeout) |
| **Executed** | Both parties' commitments exchanged | Terminal state |
| **Cancelled** | Alice cancelled (before fund or after timeout) | Terminal state |

## Contract Functions

| Function | ID | Who | Description |
|----------|-----|-----|-------------|
| InitializeV1 | 0x00 | — | Initialize swap contract state |
| CreateSwapV1 | 0x01 | Alice | Propose swap parameters on-chain |
| FundSwapV1 | 0x02 | Alice | Lock Alice's commitments via child transfer |
| ExecuteSwapV1 | 0x03 | Bob | Lock Bob's commitment + atomic release of both |
| CancelSwapV1 | 0x04 | Alice | Cancels a swap in Created state (before execute) or Funded state (after timeout); marks it Cancelled and spends the nullifier. **Implementation gap:** it takes no child call and performs no transfer/refund, so the documented refund of Alice's commitments is not implemented |

## Capability Resolution

The contract integrates with the wallet's [capability-based position resolution system](../arch/wallet.md#2-2-path-2--manifest-driven-capability-construction--all-other-contracts-).

### Capability Type Discriminants

| Discriminant | Role | State |
|-------------|------|-------|
| 0x00 | Alice | Created |
| 0x01 | Bob | Created |
| 0x02 | Alice | Funded |
| 0x03 | Bob | Funded |

### Resolution Table

| State | Role | Capability | Available Actions |
|-------|------|------------|-------------------|
| Created | Alice | 0x00 Alice+Created | FundSwap (0x02), CancelSwap (0x04) |
| Created | Bob | 0x01 Bob+Created | *(wait for Alice to fund)* |
| Funded | Alice | 0x02 Alice+Funded | CancelSwap (0x04) — after timeout |
| Funded | Bob | 0x03 Bob+Funded | ExecuteSwap (0x03) |
| Executed | either | *(terminal)* | *(none)* |
| Cancelled | either | *(terminal)* | *(none)* |

Alice always retains her Created-state capability even after funding (FundSwap
doesn't consume it), so she can cancel from either state. The contract enforces
the timeout requirement in the Cancel ZK circuit, not in the capability graph.

## ZK Circuits

### create_swap.zk

Proves the swap commitment is correctly formed:
- **Public inputs** (in `constrain_instance` order): `commitment`, `bob_commitment`, `tx_binding`, `tx_nonce`
- **Private inputs**: `alice_pub_x, alice_pub_y, bob_pub_x, bob_pub_y, send_value, send_asset_id, recv_value, recv_asset_id, timeout, alice_secret, tx_commitment`
- **Commitments**: `bob_commitment = poseidon_hash(DOMAIN_COMMITMENT, bob_pub_x, bob_pub_y)` and
  `commitment = poseidon_hash(DOMAIN_COMMITMENT, alice_pub_x, alice_pub_y, bob_commitment, send_value, send_asset_id, recv_value, recv_asset_id, timeout)`

The formula here previously read `commitment = H(alice_pub, H(bob_pub), …)` — no
`DOMAIN_COMMITMENT` tag on either hash, and the asset fields named `send_token`/`recv_token`
rather than `send_asset_id`/`recv_asset_id`. The `bob_commitment` hash is what keeps Bob's
public key off-chain, so its domain tag is load-bearing rather than cosmetic.
- **Verification**: Alice's pubkey derivation + commitment hash + Bob commitment privacy

### fund_swap.zk

Proves Alice's locked value commitment is valid:
- **Public inputs**: `value_commit.x, value_commit.y, swap_id, merkle_root`
- **Private inputs**: `value, value_blind, merkle_leaf_pos, merkle_path`
- **Verification**: Pedersen commitment `C = value * G + value_blind * H` + Merkle proof

### execute_swap.zk

Proves Bob legitimately completes the swap:
- **Public inputs**: `swap_id, bob_commitment, spent_nullifier, tx_binding, tx_nonce`
- **Private inputs**: `bob_secret, bob_pub_x, bob_pub_y, alice_recipient_x, alice_recipient_y, bob_recipient_x, bob_recipient_y`
- **Verification**:
  1. `bob_pub = bob_secret * G`
  2. `bob_commitment = H(bob_pub)` matches stored commitment
  3. `spent_nullifier = H(swap_id, bob_secret)`

### cancel_swap.zk

Proves Alice legitimately cancels:
- **Public inputs**: `swap_id, timeout, current_block, alice_pub_x, alice_pub_y, spent_nullifier`
- **Private inputs**: `alice_secret, recipient_x, recipient_y`
- **Verification**:
  1. `alice_pub = alice_secret * G` matches stored pubkey
  2. `spent_nullifier = H(swap_id, alice_secret)`

*Corrected 2026-10-11 (`F-518`).* This list opened with
"`less_than_strict(timeout, current_block)` — timeout passed (for Funded state)",
and **the circuit does not do that.** The comparison was removed on 2026-09-24,
with its derivation left at the site in `proof/cancel_swap.zk`: both operands were
prover-supplied witnesses, so the constraint was satisfiable by any prover who
chose the pair and it bounded nothing. `timeout` and `current_block` are still
published, but they are **free** — declared so in `script/circuit_free_instances.txt`,
which is where a free public input has to be accounted for.

The timelock *is* enforced, by the host rather than the proof:
`src/contract/otc_swap/src/entrypoint.rs` reads `swap.timeout` from the **stored
swap**, compares it against `get_verifying_block_height()`, and refuses a cancel
that arrives early. Neither side of that comparison is the prover's to choose,
which is precisely what the removed constraint lacked — the circuit proves the
key, and the host supplies the clock.

## Opcode Requirements

**No new opcodes needed.** All circuits use existing opcodes:

| Circuit | Opcodes Used | Status |
|---------|-------------|--------|
| `create_swap.zk` | `poseidon_hash`, `ec_mul_base`, `ec_get_x`, `ec_get_y`, `constrain_equal_base` | Existing |
| `fund_swap.zk` | `ec_mul_short`, `ec_mul`, `ec_add`, `ec_get_x`, `ec_get_y`, `merkle_root` | Existing |
| `execute_swap.zk` | `ec_mul_base`, `poseidon_hash`, `constrain_equal_base`, `ec_get_x`, `ec_get_y` | Existing |
| `cancel_swap.zk` | `less_than_strict`, `ec_mul_base`, `ec_get_x`, `ec_get_y`, `poseidon_hash`, `constrain_equal_base` | Existing |

## Use Cases

### Direct Token Swap
```rust
// Alice has WCKD, wants MLDY
// Bob has MLDY, wants WCKD

// Step 1: Alice creates swap
let swap = CreateSwapBuilder::new()
    .send_value(1000)        // 1000 WCKD
    .send_token(WCKD_ID)
    .recv_value(2000)        // 2000 MLDY
    .recv_token(MLDY_ID)
    .timeout(current_block + 1000)
    .build()?;
// Alice shares swap_id with Bob off-chain

// Step 2: Alice funds (locks 1000 WCKD)

// Step 3: Bob executes (locks 2000 MLDY, both released atomically)
// Bob receives 1000 WCKD, Alice receives 2000 MLDY

// OR Step 4: After timeout, Alice cancels → refunds her 1000 WCKD
```

### DarkIRC Private Trade
```rust
// Two users discover each other on DarkIRC
// They negotiate terms in a private message
// The swap contract handles the atomic exchange

// 1. Alice posts swap_id in private message to Bob
// 2. Bob verifies swap parameters on-chain
// 3. Alice funds → Bob executes → trade complete
```

## Architecture

The OTC swap contract source is in `src/contract/otc_swap/`:

```
src/contract/otc_swap/
├── proof/                      # ZK proof circuits (.zk files)
│   ├── create_swap.zk       # Swap proposal commitment
│   ├── fund_swap.zk         # Alice's value commitment
│   ├── execute_swap.zk      # Bob's atomic completion
│   └── cancel_swap.zk       # Alice's timeout refund
├── src/
│   ├── client/                 # Builder structs + proof generation
│   │   ├── create_swap.rs
│   │   ├── fund_swap.rs
│   │   ├── execute_swap.rs
│   │   ├── cancel_swap.rs
│   │   ├── mod.rs
│   │   └── zkbins.rs           # the circuits' `.zk.bin` blobs, embedded
│   ├── capability.rs           # Wallet capability descriptor
│   ├── entrypoint.rs           # WASM entrypoint (a single module, not a directory)
│   ├── error.rs                # Error types (26 variants)
│   ├── lib.rs                  # Contract definitions
│   └── model/mod.rs            # Data structures
└── tests/
    └── integration.rs          # 16 serialization/enum tests
```

## Integration with Money Contract

Like the [escrow contract](escrow.md), OTC Swap manages its own state machine and
uses child calls to `promissory_note::transfer_v1` (0x04) for actual token movement:

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Integration Architecture                         │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│   PromissoryNote Contract                                            │
│   ├── Owns commitment ledger (commitments, nullifiers, Merkle tree)             │
│   ├── Issues tokens (IssueV1/RevokeV1)                                  │
│   └── Transfer semantics (0x04 = TransferV1)                          │
│                                                                       │
│   OTC Swap Contract                                                  │
│   ├── Owns swap state machine (Created → Funded → Executed/Cancelled)│
│   ├── Verifies ZK proofs for fund/execute/cancel                     │
│   ├── FundSwap → child call: promissory_note::transfer_v1 (Alice's commitments)   │
│   └── ExecuteSwap → child call: promissory_note::transfer_v1 (Bob's commitments)  │
│                                                                       │
│   Flow:                                                               │
│   1. Alice creates swap on-chain → state: Created                    │
│   2. Alice funds → child transfer locks her commitments → state: Funded    │
│   3. Bob executes → child transfer locks his commitments + releases both   │
│      → state: Executed                                               │
│                                                                       │
└─────────────────────────────────────────────────────────────────────┘
```

## Security Considerations

### Double-Spend Prevention
The `spent_nullifier = H(swap_id, secret)` ensures:
- Execute and Cancel are mutually exclusive
- Only one of them can succeed
- The first one finalized wins

### Front-Run Prevention
Alice locks first, then Bob executes:
- Bob cannot be front-run — Alice's commitments are already locked when he commits
- Alice cannot walk away after Bob locks — the child transfer is atomic
- Timeout protects Alice if Bob never responds

### Timeout Integrity
The Cancel circuit does not enforce the timeout; `timeout` and `current_block` are free public inputs. The host enforces the timelock in `swap_cancel_process_instruction_v1` by comparing the stored `swap.timeout` with `get_verifying_block_height()` in Funded state.

### Value Privacy
Pedersen commitment `C = value * G + blind * H` ensures:
- On-chain values are hidden
- Commitment is binding
- Only the parties (who know the blind) can verify amounts

## Comparison

| Feature | CEX Trade | DEX Pool (Public) | DarkWow OTC Swap |
|---------|-----------|-------------------|-----------------|
| Privacy | None (KYC) | Partial (tx visible) | Full (commitments only) |
| Trust | Exchange custody | Smart contract | Trustless, private |
| Counterparty risk | Exchange hack | Pool manipulation | Zero (atomic) |
| Price discovery | Order book | AMM curve | Direct negotiation |
| Front-running | Possible | MEV | Prevented (two-phase) |

## Implementation Status

**Full MVP** — All 5 functions and 4 ZK circuits implemented, compiled, and tested.

| Circuit | Binary | Status |
|---------|--------|--------|
| `create_swap.zk` | `create_swap.zk.bin` | Compiled — commitment + bob privacy hash |
| `fund_swap.zk` | `fund_swap.zk.bin` | Compiled — Pedersen commitment + Merkle proof |
| `execute_swap.zk` | `execute_swap.zk.bin` | Compiled — Bob secret proof + nullifier + recipients |
| `cancel_swap.zk` | `cancel_swap.zk.bin` | Compiled — timeout check + Alice secret proof + nullifier |

**Tests**: 16/16 integration tests pass (serialization roundtrips, enum validation,
state machine constants, derive_id, compute_nullifier).

**Wallet resolver**: Descriptor defined in `capability.rs`. Wallet-side resolver
in `bin/dww/src/capability.rs` pending — follows the [standard integration pattern](../arch/wallet.md#5-1-manifest-discovery-pipeline).

**Two capability vocabularies, and they disagree (`F-544`).** `capability.rs` defines **four**
wallet-side discriminants — `CAP_ALICE_CREATED` (0x00), `CAP_BOB_CREATED` (0x01),
`CAP_ALICE_FUNDED` (0x02), `CAP_BOB_FUNDED` (0x03) — while `manifest.toml` publishes **two**
capabilities, `proposer` and `acceptor`. A manifest-driven resolver (the standard integration
pattern linked above) sees only the two, so the four client discriminants are reachable from
neither side. Nothing reconciles them today; this note is here so the next reader finds the
disagreement rather than one half of it.

## References

- [Escrow Contract](escrow.md) — same architecture pattern (child transfer, nullifier, state machine)
- [Wallet Architecture](../arch/wallet.md) — capability-based position resolution
- [Promissory Note Contract](promissory_note.md) — OTC swap function (0x05) for raw input/output swaps
- [Anonymous Assets](../arch/anonymous_assets.md) — commitment model
- [Opcodes](../arch/zk/opcodes.md) — ZK circuit opcode reference

## See Also

- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis
