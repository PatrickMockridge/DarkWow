# Game Room App Layer Implementation Guide

Guide for implementing app layer integrations with the Game Room contract.

## Overview

App developers build game logic on top of the Game Room contract. The contract handles stake/pot management; the app layer handles game rules, turn sequencing, and win determination.

## Integration Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     App Layer (Your Implementation)          │
│                                                              │
│  1. DarkIRC private channel (channel secret = room access)  │
│  2. Game logic (poker hands, backgammon moves, etc.)         │
│  3. Turn sequencing and action validation                     │
│  4. Win condition determination                               │
│  5. Dispute resolution (via escrow-DAO)                    │
│                                                              │
│  Uses GameRoomClient SDK to call contract                    │
└─────────────────────────────────────────────────────────────┘
                              │
                              │ SDK calls
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                   Game Room Contract (On-chain)                │
│                                                              │
│  - Stake management (Deposit/Withdraw)                       │
│  - Pot operations (PlaceBet/Raise/Call/Fold)               │
│  - Entropy source (if using TrustedSetup)                  │
│  - Settlement (via owner DAO)                               │
└─────────────────────────────────────────────────────────────┘
```

## SDK Usage

**Status: not ABI-compatible.** `GameRoomClient`'s convenience builders serialize the SDK
parameter structs in `dwow_sdk::game_room::types`, which lack fields required by the
contract's `ParamsV1` decoders (for example, `ClaimParamsV1` requires `payout_amount`,
`proof`, and `nonce` and has a 140-byte decode minimum; `CreateRoomParamsV1` requires
`block_height`, `instance_seed`, and per-field entropy parameters). The documented calls below
do not match the on-chain ABI and will not decode against the contract until the client is
synchronized.

### Initialize Client

```rust
use dwow_sdk::game_room::{GameRoomClient, EntropyMode};
use dwow_sdk::crypto::{ContractId, Keypair};

// Connect to the Game Room contract. `GameRoomClient` holds an RPC URL, a
// contract id and a keypair; it builds `ContractCall`s and does not send them.
let keypair = Keypair::random();
let client = GameRoomClient::new(
    "http://localhost:8080",  // RPC URL
    contract_id,              // Game Room contract ID
    keypair,                  // User's keypair
);
```

### Create Room

```rust
// Room owner creates room. RoomConfig has a builder in dwow_sdk::game_room
// (RoomConfig::new, with_confirmation_depth, with_entropy_contributions,
// with_max_players), but GameRoomClient::create_room does not take it: the
// convenience method takes (owner, asset_id, min_stake, max_stake, entropy_mode,
// nonce) and constructs CreateRoomParams with default settings.
let call = client.create_room(
    owner_pubkey,
    asset_id,
    100,      // min_stake
    10000,    // max_stake
    EntropyMode::TrustedSetup,
    nonce,
);
send_to_channel(channel_id, call)?;
```

### Join Room (Deposit Stake)

```rust
// Player deposits stake — the client *builds* the call; it does not send it.
let tx = client.deposit(room_id, amount);
send_to_channel(channel_id, tx)?;

// There is no `get_account`. `GameRoomClient` builds contract calls and nothing else —
// it holds an RPC URL, a contract id and a keypair, and every method returns a
// `ContractCall`. A balance is read from chain state by the caller, not from the client.
```

### Place Bet

```rust
// Player places bet
let call = client.place_bet(
    room_id,
    amount,
    BetType::Ante,  // or Bet, Blind, etc.
    nonce,          // for commitment
);
send_to_channel(channel_id, call)?;
```

### Respond to Bet (Raise/Call)

```rust
// Opponent raises
let call = client.raise(room_id, amount, nonce);
send_to_channel(channel_id, call)?;

// Opponent calls
let call = client.call(room_id, nonce);
send_to_channel(channel_id, call)?;
```

### Fold

```rust
// Player folds
let tx = client.fold(room_id);
send_to_channel(channel_id, tx)?;
```

### Entropy Contribution (TrustedSetup Mode)

```rust
// The client exposes **one** method for both phases — there is no
// `entropy_commit`/`entropy_reveal` pair. `reveal: None` commits, `reveal: Some(..)` reveals,
// and the commitment is computed by the caller.

// Commit phase
let commitment = /* pallas::Base computed client-side */;
let tx = client.contribute_entropy(room_id, commitment, None);
send_to_channel(channel_id, tx)?;

// Reveal phase (after deadline)
let tx = client.contribute_entropy(room_id, commitment, Some(secret_nonce));
send_to_channel(channel_id, tx)?;
```

### Close Pot (Room Owner)

```rust
// After betting round ends
let tx = client.close_pot(room_id, pot_id);
send_to_channel(channel_id, tx)?;
```

### Settle Pot (Room Owner/DAO)

```rust
// Determine winners off-chain (poker hand evaluation, etc.)
let winners = vec![
    (winner1_pubkey, payout1),
    (winner2_pubkey, payout2),
];

// Owner settles pot
let tx = client.settle_pot(room_id, pot_id, winners, dao_signature);
send_to_channel(channel_id, tx)?;
```

### Claim Winnings

```rust
// Winner claims their share. The winner is the client's own keypair, so claim
// takes only the room and the pot; the call is built synchronously.
let call = client.claim(room_id, pot_id);
send_to_channel(channel_id, call)?;

// Note: as with the other convenience methods above, `client.claim` constructs a
// `ContractCall` from SDK `ClaimParams` (`room_id`, `pot_id`, `winner`), which
// lacks the `payout_amount`, `proof`, and `nonce` fields required by the
// contract's `ClaimParamsV1`; this call does not match the on-chain ABI.

// There is no `get_account`: a balance is read from chain state by the caller,
// not by GameRoomClient.
```

## DarkIRC Integration

### Channel Setup

```rust
// Create private channel with secret
let channel_secret = generate_random_secret();
let channel_id = create_private_channel(channel_secret)?;

// Share channel secret with players (off-chain)
send_invite(player_list, channel_secret)?;
```

### Message Types

```rust
enum GameMessage {
    // Contract calls (broadcast for confirmation)
    Deposit(DepositParams),
    PlaceBet(PlaceBetParams),
    Raise(RaiseParams),
    Call(CallParams),
    Fold(FoldParams),

    // Game state (for coordination)
    GameState {
        round: u8,
        current_turn: Pubkey,
        action_history: Vec<Action>,
    },

    // Reveal phase for entropy
    EntropyCommitment {
        commitment: pallas::Base,
    },
    EntropyReveal {
        nonce: pallas::Base,
    },

    // Dispute
    Dispute {
        player: Pubkey,
        evidence: Vec<u8>,
    },
}
```

### Turn Sequencing

```rust
struct GameState {
    room_id: RoomId,
    current_player: usize,
    players: Vec<Pubkey>,
    phase: GamePhase,
    current_bet: u64,
    pot_id: PotId,
}

enum GamePhase {
    Waiting,      // Waiting for players
    BettingRound, // Active betting
    Showdown,     // Reveal hands
    Settled,      // Pot distributed
}

fn next_turn(&mut self) {
    self.current_player = (self.current_player + 1) % self.players.len();
}

fn validate_action(&self, action: &Action, player: Pubkey) -> bool {
    if self.players[self.current_player] != player {
        return false; // Not your turn
    }
    if self.phase != GamePhase::BettingRound {
        return false;
    }
    // Validate action is legal given game rules
    true
}
```

## Escrow-DAO for Dispute Resolution

### DAO Actions

```rust
enum DAOAction {
    // Resolve dispute
    ResolveDispute {
        room_id: RoomId,
        pot_id: PotId,
        ruling: DisputeRuling,  // Refund, Slash, PayWinner
        evidence: Vec<Evidence>,
    },

    // Cancel room
    CancelRoom {
        room_id: RoomId,
        refund_amounts: Vec<(Pubkey, u64)>,
    },
}

enum DisputeRuling {
    RefundAll,      // All players get locked funds back
    PayWinner,      // Pot to specified winner
    SlashMalicious,  // Slash malicious player's stake
}
```

## Complete Example: Poker Room

```rust
struct PokerRoom {
    client: GameRoomClient,
    channel_id: ChannelId,
    game_state: GameState,
}

impl PokerRoom {
    pub fn new(
        rpc_url: &str,
        contract_id: ContractId,
        player: Keypair,
        channel_id: ChannelId,
    ) -> Result<Self> {
        // GameRoomClient::new takes the RPC URL, the contract id and the keypair.
        let client = GameRoomClient::new(rpc_url, contract_id, player);

        Ok(Self {
            client,
            channel_id,
            game_state: GameState::default(),
        })
    }

    pub async fn handle_message(&mut self, msg: GameMessage) -> Result<()> {
        match msg {
            GameMessage::Deposit(params) => {
                // Builders are synchronous and return a ContractCall; the app
                // sends it through its own channel (`send` below).
                let call = self.client.deposit(params.room_id, params.amount);
                self.send(call).await?;
            }
            GameMessage::PlaceBet(params) => {
                // Validate bet is legal
                self.validate_bet(&params)?;
                let call = self.client.place_bet(
                    params.room_id,
                    params.amount,
                    params.bet_type,
                    params.nonce,
                );
                self.send(call).await?;
                self.game_state.current_bet = params.amount;
            }
            GameMessage::Raise(params) => {
                self.validate_raise(&params)?;
                let call = self.client.raise(params.room_id, params.amount, params.nonce);
                self.send(call).await?;
                self.game_state.current_bet += params.amount;
            }
            GameMessage::Call(params) => {
                let call = self.client.call(params.room_id, params.nonce);
                self.send(call).await?;
            }
            GameMessage::Fold(params) => {
                let call = self.client.fold(params.room_id);
                self.send(call).await?;
                self.game_state.remove_player(params.player);
            }
            // ... handle other messages
        }
        Ok(())
    }

    fn validate_bet(&self, params: &PlaceBetParams) -> Result<()> {
        // Poker-specific validation
        if self.game_state.phase != GamePhase::BettingRound {
            return Err(GameError::NotBettingRound);
        }
        if params.amount < self.game_state.big_blind {
            return Err(GameError::BetTooSmall);
        }
        Ok(())
    }
}
```

## Security Considerations

1. **Player verification**: The contract expects `player: PublicKey` in params - your app layer must verify signatures
2. **Turn order**: Enforce turn order off-chain, contract only validates balances
3. **Entropy**: For TrustedSetup, ensure all commitments are broadcast before reveal phase
4. **Disputes**: Escalate to escrow-DAO with evidence (DarkIRC messages as proof)
5. **Channel secret**: Treat as shared secret - anyone with it can join the room

## Testing

The game room is tested at Level 1 (unit tests for bet lifecycle) and Level 2
(full ZK contract execution). See [Testing Overview](../dev/testing/overview.md)
for the four-level taxonomy and command reference.

## See Also
- [Contract Manifest](../arch/manifest.md) — On-chain ABI for this contract
- [Contract Trust Model](../arch/contract-trust-model.md) — Don't trust, verify
- [Contract Safety](../dev/contracts/safety.md) — Capability safety analysis


- [Game Room Contract Specification](./game_room.md)
- [Game Room SDK Reference](../../../src/contract/game_room/README.md)
- [DarkIRC Specification](../misc/darkirc/specification.md)
- [Entropy Module](./provable_randomness.md)
