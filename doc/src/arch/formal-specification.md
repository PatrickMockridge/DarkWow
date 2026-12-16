# DarkWow — Formal Specification

This is the one page to read. For new developers, it's your starting point.
For experienced contributors, it's the reference you check when in doubt.

## What DarkWow Is

DarkWow is a privacy-preserving smart contract platform built on a zkVM
(zero-knowledge virtual machine) with Halo2 proving, WASM contract runtime,
and uncle-Merkle consensus. It began as a fork of DarkFi and makes four
architectural commitments:

1. **No DAO governance** — OCap (object capability) model instead of token-weighted voting
2. **No premine** — every DRKW minted via PoW
3. **Partially formalized** — the zkVM opcode and capability-type models are written in Lean 4 and several properties are proved there. Not all: the Orchard-class instance-derivation check still has a source-level gate, `script/circuit_instance_derivation.py`, but `proofs/lean/src/DarkFi/Circuits/` is no longer comment-only — `InstanceDerivation.lean` models the statement property (`NoFreeInstance`/`DisclosureRule`) and proves `soundness` over statement lists, `Token.lean`/`Bridge.lean` declare witness/public-input structures, and generated `Transcribed.lean` and `CircuitIndex.lean` supply kernel-checked verdicts and `CircuitDerivable` inhabitants for the twelve pairs (the old `Axioms.NoFreeInstances` was deleted). `Exchange.lean` and `All.lean` remain comment-only, and the Halo2 constraint system is still not modelled. A number of properties are **assumptions** listed in `proofs/lean/src/DarkFi/Axioms.lean`; the verification command from the repository root is `scripts/lean-build.sh build DarkFi Transcribed CircuitIndex` (a bare `lake build` compiles nothing and direct `lake` is not permitted). Read `arch/zk/opcodes.md` for the per-layer status rather than this summary.
4. **No overlay/DAG consensus** — deterministic uncle-Merkle chain with linear blocks

## Genesis

Nine contracts are deployed at genesis. See [Genesis Contracts](genesis.md)
for the complete list with ContractId derivation, consensus vs. ecosystem
classification, and bootstrap sequence.
Attestation power Layer 3 (trusted binary attestation), Oracle provides the external
data feeds that attestation predicates depend on. None of these contracts play any
role in chain consensus — they are ecosystem infrastructure, like ERC-20 pre-deploys.

All other contracts (23 of them) are WASM-deployed post-genesis via Deployooor.

## Wallet Architecture

The wallet follows the **Bitcoin Core pattern**: process separation between a
sync daemon (`dwowd`) and a command-line wallet (`dwow_wallet`) that talks to it
via JSON-RPC.

- **Sync by default** — only 5 network commands use `smol::block_on`. Everything else is synchronous local computation.
- **Visible code** — `fn main()` is 55 lines of wiring. No macro-generated code paths.
- **Modular** — `args.rs`, `config.rs`, `dispatch.rs`, `wallet.rs` are independent modules.
- **Result propagation** — no `exit()`, no `unwrap()`. Every function returns `Result`.

See [Wallet Architecture](wallet.md) for the full specification.

## Trust Model — Don't Trust, Verify

Three independent layers:

| Layer | Question | Mechanism | Trust Required |
|-------|----------|-----------|----------------|
| **Trust Tier** | Who deployed this? | Genesis check, self-deploy check, attestation lookup | Social |
| **WASM Verification** | Does the manifest match the binary? | Parse WASM exports + circuits, compare against manifest | **None** (mechanical) |
| **Attestation** | Does the binary do what it claims? | Trusted issuer inspects WASM, creates on-chain attestation | Social (deferred) |

See [Contract Trust Model](contract-trust-model.md) for the full specification.

## Contract Ecosystem — 32 Contracts, 31 with Manifests

Most contracts have a **manifest** — a TOML document describing their functions,
capability types, actions, state trees, and ZK circuits. The manifest enables a
wallet to interact with a contract without hardcoded Rust knowledge.
See [Contract Manifest](manifest.md) for the full specification. Deployooor is the
exception: it is plaintext infrastructure with no manifest.

The wallet discovers contracts by scanning `DeployV1` transactions, keying each at
`derive_public(public_key)`. Genesis manifests are embedded in the wallet and seeded
at startup; `DeployParamsV1::ix` is the new contract's `__initialize` payload, not a
manifest envelope. Contracts without manifests fall back to generic AEAD discovery.

### Genesis (9)

All nine genesis contracts — see [Genesis Contracts](genesis.md).

### DeFi (8)

- [Stablecoin](../contract/stablecoin.md) — CDP stablecoin with governance
- [DEX](../contract/dex.md) — atomic swap DEX with governance-signed config
- [Bridge](../contract/bridge.md) — cross-chain bridge (ETH, XMR, ZEC, etc.)
- [OTC Swap](../contract/otc_swap.md) — peer-to-peer atomic swap
- [Escrow](../contract/escrow.md) — simple timeout-based escrow
- [Auction](../contract/auction.md) — sealed-bid auction
- [Bearer Bond](../contract/bearer_bond.md) — bond issuance and staking
- [Pool Stake](../contract/pool_stake.md) — risk pooling and coverage allocation

### Gaming (7)

- [Baccarat](../contract/baccarat.md), [Darktoshi Dice](../contract/darktoshi_dice.md), [Roulette](../contract/roulette.md), [Slot](../contract/slot.md), [Lottery](../contract/lottery.md), [Game Room](../contract/game_room.md), [DarkBet Exchange](../contract/darkbet_exchange.md)

### DAO & Governance (3)

- [DAO Escrow](../contract/dao_escrow.md) — OCap-governed endowment
- [Drain Protection](../contract/drain_protection.md) — governance wrapper; the member exit refuses with `CustodyModelUnavailable`
- [Betting Stake](../contract/betting_stake.md) — staking with risk updates

### Identity & Reputation (3)

- [Identity](../contract/identity.md) — credential issuance and verification
- [Attestation](../contract/attestation.md) — attestation framework
- [Subscription](../contract/subscription.md) — subscription service

### Labor & Markets (3)

- [Labor Market](../contract/labor_market.md) — job marketplace with milestones
- [Insurance Market](../contract/insurance_market.md) — risk underwriting
- [Tender](../contract/tender.md) — sealed-bid tendering

### Infrastructure (2)

- [Oracle](../contract/oracle.md) — data feed with ZK-proof authentication
- [Relayer Endowment](../contract/relayer_endowment.md) — relayer funding and deployment

## Testing — 32/32 Coverage

Every deployable contract has both lightweight and heavyweight tests:

- **Lightweight** (32 tests): deploy contract via Deployooor, verify manifest storage
- **Heavyweight** (32 tests): deploy, build ZK proofs, execute through dwowd runtime
- **Python model** (97 tests in `run_all_tests`): wallet model — key/account management, AEAD scan, manifest lifecycle, trust resolution, WASM verification, transaction building, broadcast and fee handling

See [Testing Overview](../dev/testing/overview.md) for the full taxonomy.

## Getting Started

```
# Clone and build
git clone https://github.com/PatrickMockridge/DarkWow
# Development started on Codeberg and has moved to GitHub: Codeberg has banned
# cryptocurrency projects, so this repository is no longer hosted there.
cd DarkWow
cargo build --release -p dwowd -p dwow_wallet

# Run the test pipeline (Docker required)
./contrib/docker/darkwow-testnet/test_pipeline.sh --mode wallet --fresh

# Initialise the wallet database (there is no `wallet keygen` — identity is declared)
./target/release/dwow_wallet -c dww_config.toml wallet initialize

# Deploy a contract (optional trailing argument is the __initialize payload)
./target/release/dwow_wallet -c dww_config.toml contract deploy <auth> <wasm> [ix]

# Show a contract's interface from its manifest
./target/release/dwow_wallet -c dww_config.toml contract show <contract_id>

# Inspect a contract's manifest and metadata
./target/release/dwow_wallet -c dww_config.toml contract show <contract_id>
```

## Where to Go Next

| I want to... | Read this |
|-------------|-----------|
| Understand the architecture | [Wallet Architecture](wallet.md) |
| Deploy a contract | [Contract Manifest](manifest.md) |
| Verify a contract | [Contract Trust Model](contract-trust-model.md) |
| Write a ZK circuit | [Writing ZK Proofs](../zkas/writing-zk-proofs.md) |
| Run a node | [Running a Node](../testnet/node.md) |
| Understand the consensus | [Consensus](consensus/consensus.md) |
| Build a DEX or bridge | [DEX](../contract/dex.md), [Bridge](../contract/bridge.md) |
| Mine | [Mining on Testnet](../testnet/testnet-mining.md) |
| See all docs | [Documentation Index](../SUMMARY.md) |
