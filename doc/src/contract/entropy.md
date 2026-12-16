# Entropy Beacon

Verifiable randomness from DarkWow block hashes. Ported from the
[Mudra Arweave entropy beacon](https://codeberg.org/PatrickM123/mudra),
adapted from Arweave to DarkWow's own chain context.

For randomness theory and VRF-based approaches, see [Provable Randomness](provable_randomness.md).

No single party controls the seed. Callers collect the N blocks preceding the
current verifying block (`current - 1` down to `current - N`) when they derive the seed; no
contract records an anchor height via `get_last_block_height` or waits for blocks
`H + 1` through `H + N`.

## Crate

`dwow_entropy_contract` at [src/contract/entropy/src/lib.rs](../../../src/contract/entropy/src/lib.rs).

This is a **pure library crate** (`rlib`), not a standalone contract. Betting
contracts import it directly — no cross-contract calls, no separate contract state.

```toml
[dependencies]
dwow_entropy_contract = { path = "../entropy" }
```

## Protocol

```
1. Read current verifying block height C = get_verifying_block_height()
       │
2. Collect the N preceding block hashes (heights C-1 down to C-N)
       │
3. derive_seed(&blocks) → u64 seed
       │
4. Use seed for game outcome (modulo for dice roll, card draw, etc.)
```

No contract records an anchor height or waits for blocks `H+1..H+N`; callers collect the
`N` blocks preceding the current verifying block at the point they derive the seed. Block
hashes depend on all transactions in that block — collusion requires controlling the mining
majority.

## API

### `derive_seed(blocks: &[EntropyBlock]) -> u64`

Derives a deterministic u64 seed from a list of block hashes via Blake3. For each
block, feeds `height.to_le_bytes() || block_hash` into the hasher. Takes the first
8 bytes of the final hash as a little-endian u64.

```rust
use dwow_entropy_contract::{derive_seed, EntropyBlock};

// Collect 3 preceding blocks of entropy at the verifying block
let current = wasm::util::get_verifying_block_height()?.get();
let mut blocks = Vec::new();
for i in 0..3u64 {
    let h = current.saturating_sub(i + 1);
    blocks.push(EntropyBlock {
        height: h,
        block_hash: wasm::util::get_block_hash(BlockHeight::from(h))?.0,
    });
}

// Derive seed
let seed = derive_seed(&blocks);

// Use for game outcome
let dice_roll = (seed % 6) as u8 + 1;    // 1-6
let roulette = (seed % 37) as u8;         // 0-36
let card = (seed % 52) as u8;             // 0-51
```

### `EntropyBlock`

```rust
pub struct EntropyBlock {
    pub height: u64,        // block height
    pub block_hash: [u8; 32],  // 32-byte block hash
}
```

## Trust Model

- **Commitment before entropy**: The bet/commitment is recorded before the reveal
  transaction collects its entropy. No contract records an anchor height; callers collect the
  already-mined blocks preceding the verifying block.
- **No single party controls blocks**: DarkWow block hashes depend on all
  transactions submitted in that block. Manipulation requires mining majority.
- **Verifiable provenance**: The block list (heights + hashes) can be stored
  alongside the seed. Any node can re-derive and confirm `derive_seed(&blocks)`
  matches the stored seed.
- **Blake3**: Standard cryptographic hash. No exotic primitives.

## Mudra → DarkWow Adaptation

| Mudra (Arweave) | DarkWow |
|-----------------|---------|
| Post intent to Arweave as timestamp proof | Collect preceding block hashes when deriving the seed |
| Arweave block hashes via `arweave.net/block/height/{h}` | DarkWow block hashes via `wasm::util::get_block_hash(BlockHeight)` |
| Arweave block time ~2 minutes | DarkWow block time (configurable) |
| Blake3 derivation | Identical |
| Intent TXID for replay verification | Stored block list for replay verification |

## Integration with Betting Contracts

All betting contracts that need randomness import `dwow_entropy_contract` and call
`derive_seed` directly:

| Contract | Uses entropy? | Notes |
|----------|--------------|-------|
| Darktoshi Dice | Yes | Replaces ad-hoc block hash in `reveal_roll_v1` |
| Lottery | Yes | Replaces user-provided `instance_seed` |
| Roulette | Yes | Replaces manual `draw_winning_number` from block hash |
| Baccarat | Yes | Replaces manual `deal_cards` from block hash |
| Slot | Yes | Replaces manual u64 extraction from block hash bytes |
| Darkbet Exchange | No | Does not import entropy; market outcome is resolved by an oracle-supplied outcome in `ResolveMarketV1` |
| Betting Stake | No | Staking only — no randomness needed |
| Game Room | No (not the entropy crate) | Has its own `EntropyMode::TrustedSetup` and `ContributeEntropyV1` (0x09) handler storing `room.combined_entropy`; it does not import `dwow_entropy_contract` |

## Test Vectors

The crate includes 7 test vectors (`cargo test -p dwow_entropy_contract`):

| Test | What it verifies |
|------|-----------------|
| `test_derive_seed_deterministic` | Same blocks → same seed |
| `test_derive_seed_different_blocks` | Different hashes → different seeds |
| `test_derive_seed_order_matters` | Block order affects seed |
| `test_derive_seed_single_block` | Single-block edge case |
| `test_derive_seed_ten_blocks` | 10-block case |
| `test_derive_seed_known_vector` | `blake3(42 || [0u8; 32])` → `14760227444319121995` |
| `test_derive_seed_nonzero` | Non-empty input → non-zero output |

## Security

- **Confirmation depth**: 1 block already provides entropy — the verifying block's own
  hash is not yet committed during execution, so callers can only use preceding blocks. Each
  additional block defends against deeper chain reorgs. 3 blocks is a practical default; 10
  blocks is conservative.
- **No ZK proof needed**: The security is in the protocol (commitment before entropy
  collection), not in zero-knowledge proofs. Anyone can re-derive and verify.
- **Independent verification**: Store the block list (heights + hashes). Any third
  party can call `derive_seed(&stored_blocks)` and confirm the outcome.

## See Also

- [Mudra Entropy Beacon](https://codeberg.org/PatrickM123/mudra/src/branch/master/docs/entropy.md) — reference implementation
- [Darktoshi Dice](../../../src/contract/darktoshi_dice/) — first betting contract to integrate
- [Baccarat](../../../src/contract/baccarat/) — multi-round game with capital efficiency
