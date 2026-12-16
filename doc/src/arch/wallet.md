# Wallet Architecture: Capability Type Construction Engine

This document defines the DarkWow wallet architecture. It SHALL be read
in conjunction with the **[Type System Specification](type-system.md)** and
**[O-Cap: Emergent Types](ocap.md)**. The type system defines primitive types
and their behavioral positions. The o-cap document defines how primitives
compose into capability types. This document defines how the wallet, as a
**capability type construction engine**, discovers primitives at scan time,
composes them into capability types, and presents the user with actions.

## Current Implementation Status

The shipping wallet (`bin/dww`) implements a subset of the full ρ-calculus
architecture described in §§0-9 below. This section documents what works today.

### What Works [IMPLEMENTED]

- **Path 1 (Native Token):** Full scan + write for DRKW. Coinbase discovery,
  transfers, burns, fee payments — all with real ZK proofs. `scan.rs:343-508`,
  `lib.rs:797-1001`.
- **Path 2 Read (Manifest Discovery):** The scan path resolves manifests, applies
  coverage gates, and constructs typed CapRecords for all contracts. `scan.rs:588-713`.
- **AccountManager:** Declared identity, BIP39/BIP32, key derivation, key coordinates.
  `crates/dwow-accounts/src/lib.rs`.
- **wallet_construct:** The composition function exists in Rust
  (`src/sdk/src/capability.rs:462-488`) and is proven sound in Lean4
  (`proofs/lean/src/DarkFi/Capability/Wallet.lean`). Used during scan.
- **Manifest pipeline:** Author → deploy → scan → store → resolve → query.
  Full lifecycle implemented per `manifest.md`.
- **Database schema:** held_capabilities, capability_proofs, scanned_blocks,
  merkle_trees, key_lifecycle, contract_metadata, zkas_binaries — all implemented.
- **Trust tiers:** Genesis / SelfDeployed / Attested / Unverified — implemented
  in `capability.rs` with CLI display.
- **Provisional state (§6.5):** The capability spend-state lifecycle
  (Pending/Processing/Spent) via the `CapStatus` enum
  (`bin/dww/src/capability.rs`). The wallet tracks Pending (broadcast, in mempool),
  Processing (mined, immature) and Spent (confirmed, ≥100 blocks), with
  `CONFIRMATION_DEPTH=100` and `MEMPOOL_WINDOW=100` as the confirmation window.
  *(Recorded under "What Is Spec-Only [VISION]" until 2026-09-24 while its own
  sentence said "fully implemented" — the contradiction is why it moved; the
  status it describes was never in doubt.)*
- **CLI:** initialize, balance, address, scan, sync, contract show, contract deploy,
  contract lock, capabilities, tree, position, diagnostic, broadcast.
- **Full node:** P2P sync via GetTip/GetBlocks (same protocol as mining nodes),
  local SQLite DB. Zero RPC dependency for scan operations.
- **Generic prover (§6.4.1):** Manifest-driven proof construction for any contract
  with a stored manifest. SDK-side witness-binding (`prover.rs`,
  `encode_params_by_schema`), wallet-side `ProverImpl` (`prover_impl.rs`),
  `zkas_binaries` store with genesis circuit embed. Capability selection filters by
  asset_id, then requires the matches to share one `ContractId` and one capability
  identity (`select_transfer_capability`, `dispatch.rs:186-247`; `OBL-C130`).
  `resolve_transfer_contract` only maps a selected record to a manifest function.
  Non-native transfers route through
  `invoke_contract` → manifest → prover — ONE path, zero per-contract code.
- **P2P feature gate:** net-wallet (dww) and net-node + rpc (dwowd)
  active; both send-side and receive-side block relay use structured fan-out
  (`fan_out_block`, `linear_broadcast.rs:334-398`), with `p2p.broadcast()` only
  as the ≤2-peer fallback (`linear_broadcast.rs:360-365,526-533`);
  standalone compile gate in CI.

### What Is Spec-Only [VISION]

- **Write-path barb-cover selection (§6.2):** `wallet_construct` is not yet
  used for capability selection on the write path. *(Re-measured 2026-09-24 and
  still true, with one precision: it **is** used during **scan** — `scan.rs:415`
  for Path 1's coinbase construction and the Path 2 pipeline beside it, which is
  what the `[IMPLEMENTED]` bullet above means by "Used during scan". What is
  missing is the write path's *selection*: `dispatch.rs`/`lib.rs` filter by
  `asset_id` and call no barb predicate — no `Barb::`, no `required_barbs`, no
  `covers(` anywhere in either file.)*
- **Seed discipline (§6.1), and the first half of this bullet was wrong.**
  Re-measured 2026-09-24: `dispatch.rs:512-515` does draw from `OsRng`, and that
  is **§0.1.5's own rule rather than a violation of it** — "The `Seed` SHALL be
  drawn by the shell … and passed down", and `dispatch` is the shell. The draw is
  conformant and the seed is passed to `build_native_transfer(amount, recipient,
  seed)` (`lib.rs:1152-1157`). What is genuinely incomplete is the **generic**
  path: `invoke_contract` (`lib.rs:1597-1604`) takes no `Seed` at all, so Path 2's
  construction is not seed-plumbed.
- **Write-path Lean4 obligations (§7.8):** **all four are DISCHARGED** as of
  2026-09-24, and §7.8 states each one's file: `nullifier_completeness` twice
  (`Exercise.lean` for the public state, `WritePath.lean` for the transaction),
  `construct_sound` and `construct_deterministic` (`WritePath.lean`), and
  `scoped_derivation` (`KeyScope.lean`). This bullet read "*`construct_sound`,
  `construct_deterministic`, `nullifier_completeness` are stated but not yet
  proved*" until then — three quarters of it false, one quarter incomplete, and
  the fourth obligation not named at all.

### What the Shipping Wallet Can Do

- Initialize a wallet with BIP39 seed phrase
- Sync chain state via P2P (GetTip/GetBlocks — same protocol as mining nodes)
- Scan blocks for DRKW — coinbase rewards, transfers, fees, burns
- Show balance, held capabilities, and merkle tree state
- Send DRKW transfers with full ZK burn/mint proofs
- Deploy WASM contracts via Deployooor
- Inspect any contract's on-chain manifest (`contract show`)
- Invoke non-ZK contract functions generically via manifest resolution
- All operations are local — the wallet is a full node, no RPC dependency

---

## 0. Foundation: The Wallet as a Type Construction Engine

The wallet does not hardcode capability types. It constructs them at scan time
from three inputs:

1. **Primitive names discovered via AEAD decryption.** The wallet holds
   `SecretKey` names (ν-restricted to the holder's declared identity).
   It attempts decryption on every `AeadEncryptedNote` it observes on chain.
   A successful decryption means: the wallet now possesses the primitive names
   inside that note (value, asset_id, spend_hook, user_data, blind). This is
   the ρ-calculus input operation — the wallet has received a name.

2. **Contract manifests read from the chain.** The manifest declares what
   primitive types the contract's capabilities compose, what actions are
   available, and what ZK circuits verify each action's predicate. The
   manifest IS the type declaration.

3. **The type system's composition rules** ([ocap.md §2](ocap.md)). Given
   the primitives and the manifest, the wallet constructs the capability
   type. The type tells the wallet what the user can DO.

The wallet SHALL NOT store a generic `cap_id: String`. It SHALL store a
typed composition whose structure is determined by the contract manifest
and the primitives discovered during scan.

**AEAD trial decryption is the ONLY discovery mechanism.** The wallet discovers
primitives exclusively through AEAD note decryption on chain data. There is no
other path. The wallet does NOT discover primitives through Schnorr signature
verification, metadata pubkey inspection, or any other channel. Every primitive
the wallet possesses was received in an `AeadEncryptedNote` and decrypted with
a `SecretKey` the wallet holds.

**Schnorr signatures are prohibited for ZK capability contracts.** For every
capability contract the wallet does NOT:
- Verify Schnorr signatures against contract metadata pubkeys
- Produce Schnorr signatures for capability authorization
- Use signature verification as a capability discovery mechanism
- Store or manage Schnorr signing keys for per-contract capability authentication

Authorization for a capability is via ZK proof + nullifier exclusively. The ZK
circuit proves secret key knowledge — by `ec_mul_base(secret, NULLIFIER_K)` in the
curve-derivation contracts (escrow, bridge, oracle and their siblings) or by
`poseidon_hash(witness_base(7), secret)` in `promissory_note`, `box` and `purse`;
see contract-standards.md §3 — the contract verifies the proof against public
inputs from metadata, and the nullifier prevents replay.

**One exception, and it is not on the capability path.** Deployooor is plaintext
infrastructure: `DeployV1` and `LockV1` declare the deploy key in metadata and are
authorized by the transaction-level Schnorr signature (`Transaction::create_sigs` /
`verify_sigs`, one row per call in call order). The wallet produces that signature
for deploy and lock, and for no other contract. Every other call's row is empty
unless the contract's metadata declares a signer; see
`doc/src/spec/contract/deploy/scheme.md` §Signatures.
See contract-standards.md §3 for the capability rationale.

### 0.1 Component Architecture

The wallet is composed of four components. **The wallet core is all a pure
function**: its two computations — the scan (§2) and transaction construction
(§6.1) — are referentially transparent, and everything else the core does is
gather their inputs and persist their outputs. The core delegates to three
components, each with a defined interface. This decomposition is normative;
every implementation change SHALL be attributable to exactly one component.

```
┌────────────────────────────────────────────────────────────────┐
│ Wallet core (bin/dww) — owns wallet.db                         │
│   pure:  scan_block(...)                          (read, §2)   │
│          Transaction = f(caps, action, params,                 │
│                          secrets, seed)          (write, §6.1) │
│   shell: DB reads gather inputs; DB writes persist outputs     │
└───────┬───────────────────────┬───────────────────────┬────────┘
        │                       │                       │
        ▼                       ▼                       ▼
  AccountManager            dwowd-sdk             Capability SDK
  (crates/dwow-accounts)    (src/sdk: crypto/,    (src/sdk: capability.rs,
  declared identity;        tx.rs, blockchain.rs,  manifest.rs,
  key derivation and        deploy.rs, wasm/)      contract_client.rs,
  resolution                typed primitives;      generic prover)
                            tx assembly            ALL manifest paths
```

**Wallet core** (`bin/dww`). Owns `wallet.db`. Purity applies to the scan and
construction functions; the core's DB reads gather those functions' inputs and
its DB writes persist their outputs. The core SHALL contain zero contract
names. The only contract-specific citizens are **native_token** (the
consensus-critical asset, §2.1/§6.4) and **deployooor** (deployment
infrastructure — without it, manifest discovery is impossible). The nine
genesis `ContractId`s appear only in the trust-tier display table (§5.2).
Nothing else in the core names, imports, or branches on a contract.

**AccountManager** (`crates/dwow-accounts`). The declared identity (§4). ALL
secret resolution is delegated to it — `find_owner`, `resolve_key`,
`secrets_for_contract` — and every derivation step is a pure Poseidon hash
([type-system.md §8.3](type-system.md)). The wallet core SHALL NOT store raw
secrets; it stores key *coordinates* and resolves them through the
AccountManager at the moment of use.

**dwowd-sdk** (`src/sdk`: `crypto/`, `tx.rs`, `blockchain.rs`, `deploy.rs`,
`wasm/`). The nominal cryptographic primitive types
([type-system.md §8.1](type-system.md)), transaction assembly, and chain data
structures. Barb preservation holds across this boundary: no value crosses it
as `[u8; 32]` ([type-system.md §2.2](type-system.md)).

**Capability SDK** (`src/sdk`: `capability.rs`, `manifest.rs`,
`contract_client.rs`, and the generic prover). A distinct architectural
component — physically inside the `dwow-sdk` crate, logically separate from
the dwowd-sdk. It owns ALL manifest paths: manifest parsing and resolution
(the type declarations, §5), `wallet_construct` (the one composition function,
§7.1), generic action dispatch (`ManifestContractClient`), and generic proof
construction (§6.4). The wallet core calls the capability SDK; it SHALL NOT
reimplement, inline, or bypass any of these functions. A caller that needs a
multi-call transaction uses the SDK's own two-phase form, not a second assembly
composed outside it: `ManifestContractClient::prepare` assembles and binds with no
proof, and `ManifestCallPlan::prove` takes the commitment over the whole call set.

**Interface rules (normative):**

1. The wallet core SHALL NOT pass contract names into the capability SDK.
   Contract identity enters exclusively as a `ContractId` plus the stored
   manifest resolved by that id.
2. Function names and contract names are distinct namespaces and SHALL NOT
   be conflated. An action is addressed as `(ContractId, action_name)` where
   `action_name` is declared by the manifest.
3. Per-contract knowledge lives in exactly two places: the contract's own
   crate, and the contract's manifest. The manifest is the only one of the
   two the wallet reads. A contract crate is optional tooling
   ([manifest.md](manifest.md)); the wallet SHALL NOT require one.
4. The capability SDK is contract-agnostic: given the same manifest and the
   same primitives, it behaves identically whichever contract they came from.
   Specific barb compositions used by one contract are not "that contract's
   capability" — they are constructions any present or future contract may
   declare.

### 0.1.1 Crate Dependency Graph

The wallet's four components form a strict dependency ordering. Each arrow is a
compile-time dependency; no component SHALL reverse or bypass an arrow.

```
dwow-accounts (crates/)     ← dwow-sdk, dwow-serial, hex, toml, bs58, rand,
       ↑                        serde_json, sha2, hmac, pasta_curves,
       │                        chacha20poly1305 (key math + encrypted vault)
dwow-sdk (src/sdk/)         ← dwow-serial, pasta_curves, rand_core
       ↑                      (no dwow_core — the SDK is protocol-layer types;
       │                       the node crate implements ZK/VM/runtime on them)
bin/dww                      ← dwow-sdk, dwow-accounts, dwow_core, dwow_chain
       ↑                       (sync-p2p, fee-window), dwow_native_token_contract,
       │                       dwow_deployooor_contract (the two contract deps)
bin/dwowd                    ← bin/dww (test-only), dwow_core,
                               all contract crates (genesis pre-deployment)
```

Rules:
- `dwow-sdk` SHALL NOT depend on `dwow_core`. It defines the protocol types
  (`ContractCall`, `AeadEncryptedNote`, `Nullifier`, `Commitment`,
  `AssetId`, `MerkleNode`); the node crate (`dwow_core`) implements the ZK
  prover, the VM, and the runtime that operate ON those types. The transaction
  types the wallet assembles (`Transaction`, `ContractCallLeaf`) live in
  `dwow_core::tx` (`src/tx/mod.rs`) — not in the SDK. (The chain-level block
  `Transaction` is a separate type in `dwow_chain`,
  `src/linear/src/transaction.rs`.)
- `bin/dww` depends on `dwow_core` for ZK proving (`ZkBinary`, `ProvingKey`,
  `Proof`) and transaction assembly (`TransactionBuilder`) — these are
  wallet-side construction operations that require the concrete ZK machinery.
- The generic prover's **architecture** (witness-binding rules, manifest
  resolution, `CircuitWitnessMap`, `CapabilityProvider` trait) lives in the
  SDK (`src/sdk/src/prover.rs`). Its **concrete implementation** (`ZkBinary::decode`,
  `ProvingKey::build`, `Proof::create`) lives in the wallet — the SDK defines
  the contract; the wallet implements it.
- The wallet SHALL depend on exactly two contract crates:
  `dwow_native_token_contract` and `dwow_deployooor_contract` — the two
  bespoke citizens (§0.1). All other contracts enter through their stored
  manifest.

### 0.1.2 Import Rules Per Component

| Component | MAY import from | SHALL NOT import from | Rationale |
|---|---|---|---|
| **Wallet core** (`bin/dww`) | dwow-sdk, dwow-accounts, dwow_core, dwow_chain, native_token + deployooor crates | Contract crates (except native_token + deployooor); contract names as string literals (except genesis ID table, §5.2) | Native token and Deployooor are the two bespoke citizens |
| **AccountManager** (`crates/dwow-accounts`) | dwow-sdk (crypto types only: `SecretKey`, `PublicKey`, `ContractId`) | dwow_core, bin/dww, any contract crate | Pure key derivation — no chain, no wallet, no contracts |
| **dwowd-sdk** (`src/sdk`: `crypto/`, `tx.rs`, `blockchain.rs`, `deploy.rs`, `wasm/`) | dwow-serial, pasta_curves, rand_core | dwow_core, bin/dww, contract crates | Protocol-layer types only — no ZK/VM/runtime |
| **Capability SDK** (`src/sdk`: `capability.rs`, `manifest.rs`, `contract_client.rs`, `prover.rs`) | dwow-sdk (internal), dwow-serial | dwow_core (traits only — no concrete ZK types); native_token crate | Architecture separate from implementation; contract-agnostic |

Additional rules:
- The Capability SDK SHALL NOT import, reference, or special-case
  `native_token`. The two paths (bespoke and generic) meet ONLY in the wallet
  core's shell, which routes by `ContractId`.
- No component SHALL import `bin/dww` from any other component (the wallet is
  the top of the dependency graph; nothing depends on it except test crates).

### 0.1.3 Interface Contracts

The boundary between the wallet core and the Capability SDK SHALL be:
- `wallet_construct(resource: &str, action: &str, primitives: Vec<Primitive>, required_barbs: &[Barb]) -> Option<TypedCapability>` — the ONE composition function (type-system.md §6.3, ocap.md §2; `src/sdk/src/capability.rs:476`)
- `ManifestContractClient::build(function, params, wallet_state) -> Result<(Vec<u8>, Vec<Vec<u8>>), String>` — generic action dispatch **and generic proof construction**: the `Vec<Vec<u8>>` it returns *is* the proof set (§6.4.1). It binds **one** call; a caller assembling a multi-call transaction (a fee call, a parent call) uses `prepare` + `ManifestCallPlan::prove` instead, so that every proof in the transaction binds the whole call set (`OBL-C198`)
- `CircuitWitnessMap::from_manifest(circuit_name: String, namespace: String, entries: &[String]) -> Result<CircuitWitnessMap, ProverError>` — witness-binding rule parser (`src/sdk/src/prover.rs:200`)

*Corrected 2026-10-11 (`F-324`).* A third bullet stood between those two, reading
`ProverContext::build_proof(cap: &dyn CapabilityProvider, params: &str) -> Result<Vec<Proof>, Error>`
— "generic proof construction (§6.4.1)". **`ProverContext` has no such method**: its whole
public surface is `new(...)`. The two types its signature named are real but do other work —
`CapabilityProvider` (`src/sdk/src/prover.rs`) is the *data* trait a capability answers
questions through (its note fields, its spending secrets, its Merkle path and root), and
`CircuitWitnessMap::from_manifest` is the parser the bullet beneath already lists. Proofs are
built by the client, which is why the line above carries both jobs: the dispatch site takes
`client.build(...)`'s first value as call data and its second as the proof set. The phantom
bullet named a seam that does not exist between two that do.

*Corrected 2026-10-12 (`F-370`).* Two of the interface bullets above were
transcribed short of the code. `wallet_construct` takes `resource: &str` and
`action: &str` ahead of its primitives, and takes `Vec<Primitive>` rather than
`&[Primitive]` (`src/sdk/src/capability.rs:476`).
`CircuitWitnessMap::from_manifest` takes `circuit_name: String` and
`namespace: String` ahead of `entries`, and returns
`Result<CircuitWitnessMap, ProverError>` — a bare map only on success — not a
`CircuitWitnessMap` (`src/sdk/src/prover.rs:200`). `ManifestContractClient::build`
(as `function, params, wallet_state`) and the `WalletStateProvider` bullets were
checked and match.

The boundary between the Capability SDK and the wallet's state SHALL be the
`WalletStateProvider` trait (`src/sdk/src/contract_client.rs`) — the ONLY
surface through which generic contract clients read wallet state. Its
methods SHALL be exactly:
- `default_address() -> Result<String, String>` — the wallet's default receiving address
- `held_capabilities_by_asset(asset_id: &str) -> Result<Vec<CapInfo>, String>` — held capability records for an asset (§6.2 selection input)
- `get_merkle_proof(cap_id: &str) -> Result<MerkleProofInfo, String>` — inclusion proof siblings + leaf position for a held capability
- `get_secret() -> Result<String, String>` — the default wallet secret (bs58), resolved at the moment of use (§4)
- `load_zkas_binary(contract_id: &str, namespace: &str, circuit_name: &str) -> Option<Vec<u8>>` — zkas circuit bytes from the wallet's `zkas_binaries` store (§3, §6.4.1 step 3)
- `bind_witness_values(contract_id: &str, witness_map: &CircuitWitnessMap, zkas_bytes: &[u8], seed: [u8; 32], params: &[(String, NoteFieldValue)]) -> Result<Vec<Option<NoteFieldValue>>, String>` — bind witness slots and return circuit-computed values without proving (first half of §6.4.1; `src/sdk/src/contract_client.rs:157`)
- `generate_proof(contract_id: &str, witness_map: &CircuitWitnessMap, zkas_bytes: &[u8], seed: [u8; 32], params: &[(String, NoteFieldValue)], tx_commitment: pallas::Base) -> Result<(Vec<u8>, Vec<Option<NoteFieldValue>>), String>` — proof construction via the wallet's concrete ProverImpl (§6.4.1); the SDK owns witness binding, the wallet owns the ZK machinery (`src/sdk/src/contract_client.rs:137`; concrete impl `bin/dww/src/lib.rs:921`)

*Corrected 2026-10-12 (`F-370`).* This bullet read
`generate_proof(contract_id, witness_map, zkas_bytes, seed) -> Result<Vec<u8>, String>`.
The trait method takes a trailing `params: &[(String, NoteFieldValue)]` (the
action's typed parameters, bound as `param:<field>` witnesses) and returns
`Result<(Vec<u8>, Vec<Option<NoteFieldValue>>), String>` — the proof bytes *and*
the bound produce-side note values, not the bytes alone
(`src/sdk/src/contract_client.rs:137`).

A contract client that needs wallet state not expressible through this trait
SHALL NOT be given a side channel — the trait is extended by MoC review, or
the contract's manifest is corrected (§2.2).

The boundary between the wallet core and the AccountManager SHALL be:
- `resolve_key(coords: &KeyCoordinates) -> Result<OwnedSecretKey, Error>` — resolve stored coordinates to secrets at the moment of use (§4)
- `find_owner(cid: &ContractId, instance_seed: &[u8], pubkey: &PublicKey) -> Option<KeyCoordinates>` — discover key ownership at scan time (§2.1)
- `secrets() -> Vec<SecretKey>` — master secrets for trial decryption (Path 1)
- `secrets_for_contract(cid: &ContractId, instance_seed: &[u8]) -> Result<Vec<SecretKey>, Error>` — per-instance derived secrets (Path 1)

The boundary between the wallet core and dwowd-sdk SHALL be:
- All cryptographic primitive types SHALL cross this boundary by their nominal
  newtype, never as `[u8; 32]` or `pallas::Base` (type-system.md §2.2)
- `Transaction`, `ContractCallLeaf` (`dwow_core::tx`, `src/tx/mod.rs`) + `ContractCall` (dwow-sdk `tx.rs`) — transaction assembly types
- `AeadEncryptedNote`, `Nullifier`, `Commitment`, `AssetId`, `MerkleNode` — protocol types
- `TransactionBuilder`, `DarkForest`, `DarkLeaf` — transaction tree construction

### 0.1.4 Module Map Per Component

**Wallet core** (`bin/dww/src/`):
```
lib.rs               — Dww struct, pure functions, DB shell, initialize_wallet
args.rs              — CLI argument parsing (WalletCommand tree)
main.rs              — binary entry: RPC-first / LocalWallet routing
config.rs            — TOML config (chain/cache/wallet paths, [net] peers, identity)
capability.rs        — CapStatus lifecycle + CapabilityResolver (position browser)
scan.rs              — Path 1 (native) + Path 2 (manifest) pure scan functions
dispatch.rs          — CLI command classification + dispatch (shell layer)
fee_builder.rs       — FeeV3 / storage fee computation via dwow_chain::fee_window
walletdb.rs          — SQLite schema + CapRecord persistence, held_capabilities queries
local_wallet.rs      — SQLite-only handle (no sled, no P2P)
contract_imports.rs  — native_token constants, client registry, contract-id lookup
contract_metadata.rs — contract metadata record types
manifest_resolver.rs — on-chain manifest queries (RPC-free; wallet IS a full node)
deploy.rs            — DeployV1 transaction data extraction
prover_impl.rs       — ResolvedCapProvider (generic manifest-driven proving)
p2p_wallet.rs        — wallet-owned P2P client (P2pWalletConfig/SeedAddr)
rpc_server.rs        — unix-socket JSON-RPC server (wallet daemon IPC)
wallet_rpc_client.rs — connect-per-call unix-socket JSON-RPC client
sync_task.rs         — P2P chain sync loop (dwow_chain::sync_connection::SyncPeer)
integrity.rs         — DB integrity check types
manifest_verify.rs   — manifest/WASM verification helpers (`verify`,
                       `extract_embedded_circuits`, `ManifestWasmVerdict`)

*Corrected 2026-12-16.* An earlier correction (`F-326`, 2026-10-11) removed a
`manifest_verify.rs` line claiming no such module exists. That was wrong:
`bin/dww/src/manifest_verify.rs` exists and is declared at `bin/dww/src/lib.rs:122`.
`scan.rs` uses `extract_embedded_circuits` to pull circuit binaries from a `DeployV1`
WASM blob (recording `manifest_wasm: None`), and `contract show` (`dispatch.rs:375`)
displays the stored `manifest_wasm_verdict` when present. However, the
manifest-vs-WASM `verify` function has no production caller outside its own tests, and
because `DeployV1` carries no manifest, scan-time manifest-vs-WASM verification is not
wired; the manifest-vs-entrypoint agreement that *is* enforced runs at build time over
the source tree (`scripts/check-manifest-entrypoint-agreement.sh`), and
`contract-trust-model.md`'s own "Layer 1" is a *trust tier* rather than a verification.
ffi.rs               — C ABI for language bindings
```

**Capability SDK** (`src/sdk/src/`):
```
capability.rs        — wallet_construct, Primitive, Barb, TypedCapability
manifest.rs          — ContractManifest, manifest parsing, typed-field resolution
contract_client.rs   — ManifestContractClient, ContractClient trait, WalletStateProvider
prover.rs            — generic prover architecture, witness-binding rules
```

**dwowd-sdk** (`src/sdk/src/` — physically same crate, logically distinct component):
```
crypto/     — nominal primitives (SecretKey, PublicKey, Nullifier, Commitment, AssetId,
              MerkleNode, ContractId, FuncId), AEAD notes, keypair, pedersen, poseidon
tx.rs       — ContractCall, TransactionHash types
blockchain.rs — block/chain data structures, reward schedule
deploy.rs   — DeployParamsV1, deploy instruction types
wasm/       — WASM host functions
```

**AccountManager** (`crates/dwow-accounts/`):
```
lib.rs      — AccountManager, OwnedSecretKey, KeyCoordinates, MiningRecipient
```

### 0.1.5 Purity Rules (extension of §6.1)

1. **Seed rule**: The `Seed` SHALL be drawn by the shell (dispatch or RPC handler)
   and passed down. No function below the shell SHALL draw from ambient
   randomness (`OsRng`, `thread_rng`, or any system entropy source). This makes
   every construction below the shell byte-deterministic given the Seed.
2. **Shell isolation**: The shell gathers inputs (reads the wallet DB for held
   capabilities and Merkle proofs, draws a fresh `Seed`) and passes them to the
   pure construction function `f`. The shell performs I/O; `f` does not. This
   is the functional-core/imperative-shell discipline (§6.1).
3. **Proving randomness**: The Halo2 proving randomness SHALL also derive from
   `Seed`. The existing `deterministic_zk_enabled()` flag (seeds `StdRng(0)`)
   is a pipeline-level override; in production, the Seed supplies the entropy.

## 1. Wallet State as a Pure Function

Per the type system's referential transparency requirement:

```
WalletState = f(AccountManager, ChainBlocks)
```

- **AccountManager** provides the declared identity and per-block derived
  keys ([type-system.md §8.3](type-system.md)). Every derivation step is a
  pure Poseidon hash.
- **ChainBlocks** are the synced P2P blocks stored locally in `wallet.db`.

Given identical inputs, the wallet SHALL produce byte-identical state.
This is possible because every operation in the deterministic pipeline is
a pure function ([type-system.md §7](type-system.md)):

1. Key derivation: `poseidon_hash([secret, cid, instance])` — pure
2. AEAD decryption: deterministic for given ciphertext + key
3. Capability commitment: `poseidon_hash(7 elements)` — pure
4. Nullifier: `poseidon_hash(2 elements)` — pure
5. Merkle tree: ordered append to `BridgeTree` — deterministic
6. Block iteration: sequential by height — deterministic
7. SQLite inserts: `INSERT OR IGNORE` — idempotent

This section specifies **confirmed** wallet state. The write path (§6) adds a provisional
layer for transactions in flight; the refinement `WalletState = ConfirmedState ⊕
ProvisionalState` (§6.5) preserves this guarantee — provisional state never mutates the
pure function defined here.

## 2. Scan Paths: Primitives → Capability Types

The wallet discovers capabilities through two scan paths. Both operate on
local chain state (no network fetches, no RPC). Both construct capability
types from discovered primitives.

### 2.1 Path 1: Native Token (Consensus Coinbase + Transfer)

The native token is the sole special-citizen path because it is the
consensus asset required for fee payment. The scan handles two receive
shapes — the consensus coinbase (`PoWRewardV1`, func `0x05`) and the
peer-to-peer transfer (`TransferV1`, func `0x03`).

#### Coinbase receive (`PoWRewardV1`)

1. Decodes `AeadEncryptedNote` from coinbase call data.
2. Attempts AEAD decryption with each wallet secret.
3. If decryption succeeds: the wallet possesses the coinbase primitive names.
4. Constructs the capability type:

```
Capability(native_token_coinbase, reward) ≡ compose(
    SecretKey(↓spend, ν-restricted),
    Commitment(↓commit, value = reward),
    Nullifier(↓nullify),
    ContractId(↓dispatch = NATIVE_TOKEN),
    FuncId(↓gate = PoWRewardV1),
    AssetId(↓denominate = DRKW),
    MerkleNode(↓prove-inclusion)
)
```

5. Stores the typed composition in `held_capabilities`.

#### Transfer receive (`TransferV1`)

A transfer output note is discovered by the same AEAD trial-decryption. The note is encrypted to the
public key embedded in the recipient's address — the master key for a default address, a per-block key
only if a cycled address was given. On decrypt, the wallet constructs the transfer capability type:

```
Capability(native_token_transfer, value) ≡ compose(
    SecretKey(↓spend = note.spend_secret),     // the note carries the fresh spend secret
    Commitment(↓commit, value),
    Nullifier(↓nullify = poseidon(note.spend_secret, commitment)),
    ContractId(↓dispatch = NATIVE_TOKEN),
    FuncId(↓gate = TransferV1),
    AssetId(↓denominate = DRKW),
    MerkleNode(↓prove-inclusion)
)
```

The spending key is the note's `spend_secret`, **not** the AEAD-decrypting key. The `key_coords`
recorded for the capability SHALL resolve to the `spend_secret` owner so the commitment's nullifier is
recoverable on the spend path.

**Trial-key rule.** The scan SHALL trial-decrypt with the wallet's master secret AND the per-block
secret for the scanned height. A per-block-secret derivation failure SHALL **warn and fall back to
master secrets** — it SHALL NOT hard-error and silently drop master-decryptable transfer notes.

**Decrypt soundness (`↓discover`).** A note decrypts to a capability only when the trial key is the
note's recipient key (`decrypt_sound`, `proofs/lean/src/DarkFi/Net/Receive.lean`) — *given*
`Axioms.aead_key_committing`, the AEAD key-committing property the theorem's budget of 1 records.
That assumption is what the statement actually rests on: `aead_open` is opaque, so no byte-level
cipher, KDF or nonce derivation is modelled, and the property asserted (a ciphertext authenticates
under at most one key) is the unconditional strengthening of the deployment's ~2⁻¹²⁸ probabilistic
guarantee — the same species of over-statement `poseidon_collision_resistance` carries, recorded in
`proofs/lean/README.md`'s honest-scope section. Before 2026-09-24 this citation pointed at a
`decrypt` defined as `if k = n.recipient then … else none`, whose `decrypt_sound` was true of that
branch rather than of any ciphertext. The receive path is exercised end-to-end by
`test_transfer_accepts_through_accept_block`, which receives through the sync→scan path
(`insert_synced_block` then `scan_blocks`) — so a zero-discovery result in the Docker devnet is a
key/address or sync-ordering defect, never a decrypt-logic defect.

### 2.2 Path 2: Manifest-Driven Capability Construction (All Other Contracts)

There is no "generic" capability. Every capability has a specific type
construction composing specific primitive types. The wallet constructs
these types from the contract's manifest, which declares what capabilities
the contract recognizes and what primitives each capability composes.

For every contract call in every transaction:

1. Scans `call.data` for `AeadEncryptedNote` structures.
2. Attempts decryption with each wallet secret. If decryption succeeds:
   the wallet possesses the primitive names inside that note.
3. Reads the contract's manifest from on-chain storage. The manifest
   declares what capabilities the contract recognizes and what primitive
   types each capability composes (`[[capabilities]]` + `[[actions]]`).
4. Matches the decrypted note against a declared capability in the
   manifest. The manifest tells the wallet what type to construct.
5. Constructs the specific capability type per the manifest's
   declaration — composing the primitives the manifest names.
6. Stores the typed composition in `held_capabilities`.

**Coverage gate**: Step 5 SHALL apply `wallet_construct` — the pure function
that checks whether the composed barbs of the declared primitives cover the
action's required barbs. If coverage fails, the note is dropped. This is the
**coverage gate**: an uncovered composition is not a valid capability type.
The fix is always to correct the contract's manifest declarations, never to
add wallet code ([type-system.md §13](type-system.md)).

The manifest IS the type declaration. Every contract SHALL declare its
capabilities in its manifest. The wallet SHALL NOT need per-contract code
because the manifest provides the type structure. The AEAD decryption
identifies WHICH capability the wallet holds; the manifest identifies
WHAT TYPE that capability is.

### 2.3 Scan Functionality by Contract Tier

Path 2 is one code path with two behaviors, selected by the contract's tier
([contract-wasm-type-system.md §C.0.4](contract-wasm-type-system.md)). The tier is
carried in the contract's manifest `note_schema` — never hardcoded in the wallet.
The wallet reads the fields the manifest declares; the declared field set IS the
tier.

**L1 (transferable o-caps — Promissory Note, Box, Purse).** The wallet performs
**trajectory identification** ([contract-wasm-type-system.md §C.8](contract-wasm-type-system.md)):
it trial-decrypts AEAD notes on new Merkle leaves and, for each note it can
decrypt, SHALL read the primitive attributes plus the trajectory-identifying
fields:

- `nullifier` — the nullifier of the consumed object, matched against the wallet's
  held objects to mark them consumed.
- `merkle_root` — the Merkle root that anchored the consumed object, to verify it
  existed at block time.
- the new leaf's position — **recovered structurally**, not read from a note field: the
  scanner gets it from the Merkle insert (`OBL-C181`), to locate the new object in
  subsequent blocks.
- `commitment` — the new Merkle leaf itself ([manifest.md](manifest.md)); the wallet
  records the capability with its real `value`, `asset_id`, and `commitment`.

**L2 (static records — Identity, Oracle, Attestation, MultiSig).** The wallet
performs **flat note discovery** ([contract-wasm-type-system.md §B.8](contract-wasm-type-system.md)):
it trial-decrypts AEAD notes and SHALL read the capability-identifying fields only
(`amount`, `asset_id`, `owner_commit`). There is no trajectory to identify — the
single object is uniquely identified by its public resource ID. No Merkle leaf, no
`commitment` field.

The `note_schema` field set is therefore what selects the scan behavior: an L1
schema declares `commitment` (plus the trajectory fields); an L2 schema declares
capability-identifying fields and no `commitment`. The wallet applies the same
generic field reads in both cases; a note whose plaintext does not match the
declared `note_schema` is dropped, per §2.2.

NativeToken remains the sole Path 1 bespoke citizen (§2.1); its scan is unaffected
by this distinction.

## 3. Data Stores

The wallet has a single database: `wallet.db` (SQLite). Each table stores
a specific category of information in the capability type construction
pipeline.

| Table | Contents | Type-Level Role |
|-------|----------|-----------------|
| `chain_blocks` | Synced blocks by height | Raw material for scan |
| `held_capabilities` | Typed capability compositions | Constructed types |
| `capability_proofs` | Merkle proofs for each held capability | `↓prove-inclusion` evidence |
| `scanned_blocks` | Scan progress markers | Pure function checkpoint |
| `merkle_trees` | Capability commitment tree checkpoints | Merkle root state |
| `key_lifecycle` | Additive lifecycle keys | ν-restricted name store |
| `contract_metadata` | On-chain contract manifests | Type declarations |
| `zkas_binaries` | Circuit binaries keyed by (ContractId, namespace, circuit name) | Predicate languages L_{r,s} for the generic prover (§6.4) |

Genesis and user-deployed contracts' circuit binaries both travel in a
`DeployV1` payload — the genesis deployment transactions for genesis contracts,
the deploy transaction for user-deployed contracts — and are extracted when the
wallet scans that transaction and stored in `zkas_binaries` keyed by the
(well-known or derived) `ContractId` ([manifest.md](manifest.md) Circuit Binary
Delivery). Held capabilities discovered through Path 2
(§2.2) store their AccountManager key *coordinates* (§0.1), never raw secrets.

The write path adds a **provisional** per-capability spend-state store (§6.5)
(`Pending`/`Processing`/`Spent`); the pending-transaction record described in §6.5 is
not implemented in `wallet.sql`. These hold no confirmed
authority — they are reconciled into the tables above when a block is scanned.

## 4. Authority: Name Possession Only

The wallet enforces the authority model from [type-system.md §5](type-system.md):
a process SHALL perform action A if and only if it possesses the name for A.

- `AccountManager` provides the declared identity as `OwnedSecretKey`
  ([type-system.md §8.3](type-system.md)). No `::random()` constructor exists
  on `OwnedSecretKey`. The declared identity cannot be fabricated.
- `MiningRecipient` is constructible ONLY from `from_account()`. A bare
  `PublicKey` parsed off the wire cannot become a coinbase recipient.
- `secrets_for_contract()` derives per-contract keys from the declared
  identity. The derivation is deterministic and reproducible.

No ambient authority exists. The wallet SHALL NOT have a "user identity"
field. It SHALL NOT store or reference a principal identifier. Authority
flows ONLY through explicit name possession at the type level.

## 5. Manifest-First Discovery

Contracts carry their own type declarations on-chain — TOML manifests
embedded in deployment transactions. The manifest declares:

- What primitive types the contract's capabilities compose (the `requires`
  fields in `[[actions]]`).
- What actions are available (the `[[functions]]` section).
- What ZK circuits verify each action's predicates (the `[[circuits]]`
  section).
- What parameters each function expects (the `[[parameters]]` section).

The wallet reads the manifest and constructs capability types without
per-contract code. Adding support for a new contract requires zero wallet
code changes. The manifest IS the type declaration.

### 5.1 Manifest Discovery Pipeline

```
Genesis: wallet embeds and seeds eight genesis manifests at startup
  (native_token plus seven ecosystem: promissory_note, attestation, box,
  identity, multisig, oracle, purse); the host carries seven manifests in the
  genesis DeployV1 transactions, but scan treats DeployV1 `ix` as the
  `__initialize` payload and never reads a manifest from it
  → wallet seeds manifests at startup
Post-genesis: manifest is a wallet-side declaration for a known contract
  → wallet.store_manifest() stores type declaration
  → CapabilityResolver reads manifest
  → Wallet constructs capability types from manifest + discovered primitives
  → CLI: contract show / contract invoke --params
```

`DeployV1` `ix` is the new contract's `__initialize` payload; the wallet does not
parse a manifest out of it. Post-genesis DeployV1 discovery sets `manifest_json` to
`None` and stores no manifest from the deployment transaction.

### 5.2 Trust Model

Manifests can lie. The wallet SHALL defend against this with three layers:

1. **WASM Verification (mechanical):** Parse WASM binary, extract exports
   and circuit data sections, compare against manifest claims.
2. **Genesis Capabilities (social):** Trusted issuers create on-chain
   attestations for contracts they have inspected.
3. **Caveat Emptor (user):** Trust tiers annotate contract displays. The
   wallet SHALL NOT block interaction based on trust tier. It warns. The
   user decides.

## 6. The Write Path: Transaction Construction (Exercise)

Sections 1–5 specify the wallet's **read path** — Discover and Hold. This section
specifies the **write path** — Exercise — the formal dual of the scan. Where the scan
*receives* a name (the AEAD input operation, §2) and constructs a capability type, the
write path *exercises* a held capability: it generates the zero-knowledge proof that
inhabits the capability type's predicate language L_{r,s} ([ocap.md §6](ocap.md)),
publishes the nullifier that consumes the name, and emits an authenticated `Transaction`
([type-system.md §8.2](type-system.md)).

The write path SHALL uphold the same discipline the read path does: it is a **pure
function** (§6.1), it selects inputs by **barb coverage** (§6.2), it has exactly **one
bespoke citizen** (§6.4), and — because broadcasting a transaction creates state that is
not yet on the chain — it introduces a formally-delimited **provisional state** (§6.5)
that reconciles against confirmed state without ever mutating it.

### 6.1 Exercise Is a Pure Function

Per the referential-transparency requirement of §1, transaction construction SHALL be a
pure function:

```
Transaction = f(SelectedCapabilities, Action, Params, Secrets, Seed)
```

- **SelectedCapabilities** — the held capabilities being exercised (§6.2), each with its
  primitive names, commitment, and Merkle inclusion proof.
- **Action** — the manifest-declared action being invoked, with its
  `requires`/`consumes`/`produces` and its `proof_circuit` ([manifest.md](manifest.md)).
- **Params** — pure business-logic arguments. The capability being exercised is NEVER in
  the params; the wallet selects it (§6.2).
- **Secrets** — the ν-restricted spending names from the `AccountManager` (§4).
- **Seed** — the explicit randomness name. Every blind, every ephemeral key, and the
  Halo2 proving randomness SHALL be derived from `Seed`. No construction step SHALL draw
  from ambient randomness.

Given identical inputs, `f` SHALL produce a byte-identical transaction. This is the
write-path analogue of §1's guarantee that "AEAD decryption is deterministic for a given
ciphertext + key": by making `Seed` an explicit name rather than ambient authority, the
whole pipeline — capability selection, note encryption, nullifier derivation, ZK proving —
is a reproducible pure computation. The effectful shell that gathers the inputs
(reads the wallet DB for held capabilities and Merkle proofs, draws a fresh `Seed`) SHALL
be separated from `f`; only the shell performs I/O. This is the functional-core /
imperative-shell discipline the scan already follows.

### 6.2 Barb-Cover Input Selection

The wallet SHALL select `SelectedCapabilities` so that the union of their barbs covers the
Action's required barbs, using the same `wallet_construct` composition rule the read path
uses at discovery ([ocap.md §2](ocap.md), [type-system.md §6.1](type-system.md)):

```
covers( ⋃ barbs(SelectedCapabilities), requiredBarbs(Action) ) = true
```

Selection by asset value alone SHALL NOT satisfy this requirement: a capability is
eligible only if its constructed type's barbs cover the action's `requires`. This is the
write-path use of the soundness invariant `walletConstruct_sound` (§7.1) — the read path
proves the invariant when it *constructs* a held type; the write path enforces it when it
*exercises* one. A capability whose spend-state is `Pending` or `Processing` SHALL NOT be selected — those are the two states in which its authority is not yet confirmed (§6.5). *Corrected 2026-10-11 (`F-320`): this said "a capability in the `Reserved` state", and `CapStatus` has no such variant, so the SHALL named a state nothing can be in.* **Current code gap (2026-12-16):** this requirement is not fully met. Pending capabilities are stored with `revoked = 0`, and the generic selection paths — `select_transfer_capability` fed by `get_held_capabilities(Some(false))`, and `WalletStateProvider::held_capabilities_by_asset` — do not filter by status. Only the fee/native `get_capabilities_by_asset` adds `status IS NULL OR status = ''`, so a `Pending` capability can still be selected on the generic transfer/invoke path.

### 6.3 The Construction Pipeline

For an invocation `dwow_wallet contract invoke <contract_id> <action> --params '{...}'`,
`f` SHALL:

1. Resolve the manifest for `<contract_id>` (§5; the manifest is the type declaration).
2. Select held capabilities whose composed barbs cover the action's `requires` (§6.2).
3. Derive all blinds and proving randomness from `Seed` (§6.1).
4. Compute the **nullifier** for each consumed capability and publish every such nullifier
   in `Transaction.nullifiers`. A consumed capability whose nullifier is absent from
   `Transaction.nullifiers` SHALL be a construction error (nullifier completeness, §7.8).
5. Generate the ZK proof(s) that the holder knows the witnesses satisfying L_{r,s}, using
   the action's `proof_circuit` (§6.4).
6. Attach the fee capability (DRKW) per the fee builder; the fee input's nullifier is
   likewise published in `Transaction.nullifiers`.
7. Return the `Transaction { calls, proofs, signatures, tx_commitment, nullifiers }`
   (`dwow_core::tx::Transaction`, `src/tx/mod.rs`). `signatures` holds one row per
   call in call order; every row is empty for a capability transaction (§0). The
   only rows the wallet signs are the plaintext Deployooor deploy/lock rows.
   Broadcast (§6.5) is the shell's responsibility, not `f`'s.

The capability (the note being exercised) is NOT in the params. The params are pure
business-logic arguments. The wallet automatically selects capabilities, generates ZK
proofs, and publishes nullifiers.

### 6.4 One Bespoke Citizen, Write Side

Per §9 (read side) and [type-system.md §13](type-system.md), the write path SHALL have
exactly one bespoke citizen: **NativeToken**, the consensus-critical asset. Native
transfers, burns, and fee payments SHALL be constructed by the hardcoded NativeToken
client. Every other contract — genesis or user-deployed — SHALL be constructed
generically from its manifest by the capability SDK's **generic prover** (§0.1): no
per-contract wallet code, and no compiled-in proof builder, is required
([manifest.md](manifest.md); the wallet is a generic capability engine). Adding a second
bespoke construction path breaks the write path's design exactly as it would break the
scan (§9).

#### 6.4.0 Write-Path Obligations (NativeToken)

Two integrity obligations bind every NativeToken write:

- **Commitment-tree integrity.** The wallet SHALL build a commitment's Merkle proof against the **global**
  native-token commitment tree — all commitments from all wallets, appended in mint order, padded with the
  chain's incremental empty-subtree hashes — never against a wallet-local subset tree. The input
  `merkle_root` SHALL equal a key in the on-chain `commitment_roots_db`; otherwise the transfer is rejected
  at exec with `TransferMerkleRootNotFound`.
- **Spending-key persistence.** A received `TransferV1`/`SpendV1` output carries a **fresh**
  `spend_secret` that is not derivable from any account. The wallet SHALL persist that `spend_secret`
  with the capability so the spend path can recover the commitment's spending key. `key_coords`
  (master/per-instance re-derivation) SHALL NOT be used to recover a fresh `spend_secret`.

#### 6.4.1 The Generic Prover

Given `(ContractId, action, params)` and the selected capabilities (§6.2), the
capability SDK SHALL construct the proof(s) as follows:

1. Resolve the stored manifest by `ContractId` (§5).
2. Find the manifest action and its function; the function's `proof_circuit`
   names a `[[circuits]]` entry `(name, namespace)`.
3. Load the zkas binary for `(ContractId, namespace, name)` from the
   `zkas_binaries` store (§3) — extracted from the `DeployV1` payload (genesis
   deployment transactions for genesis contracts, deploy-scan for user-deployed).
4. Decode it (`ZkBinary::decode`), obtaining the circuit's ordered witness
   list (`ZkBinary.witnesses: Vec<VarType>`).
5. Bind every witness slot per the **witness-binding rule** below.
6. Build the proving key (`ProvingKey::build`, cacheable per circuit) and
   create the proof, with all proving randomness derived from `Seed` (§6.1).

**Witness-binding rule.** A zkas binary's witness section is an *ordered,
typed, unnamed* list — heap names exist only in the optional debug section
and SHALL NOT be load-bearing. Binding is therefore ordered and
manifest-declared: the manifest's `[[circuits]]` entry SHALL carry a
`witness_map` — one entry per witness slot, in slot order (array index =
slot), each naming its source ([manifest.md](manifest.md), Typed Capability
Fields). The vocabulary is closed; an unknown source is a parse error, not a
passthrough. Three categories:

**Input sources** (bound from the wallet's resolved data):

| Source | Meaning | Compatible `VarType` |
|--------|---------|----------------------|
| `note:<field>` | Field from the selected capability's decrypted note (`note_schema`) | `Base`, `Scalar`, `Uint64`, `Uint32`, `EcPoint` |
| `param:<field>` | Field from the action's `[[parameters]]` | per parameter type |
| `secret` / `secret:<name>` | Spending key, resolved via AccountManager key coordinates (§0.1) | `Base` |
| `merkle_path` / `merkle_path:current` / `merkle_path:cumulative` | Inclusion proof (`capability_proofs`, §3); trajectory-relative per [contract-wasm-type-system.md §C.6](contract-wasm-type-system.md) | `MerklePath` |
| `leaf_position` | The capability's leaf position | `Uint32` |
| `tx_commitment`, `tx_nonce` | The transaction binding names | `Base` |

**Named blinds** — `blind:<name>`: a fresh blind derived from `Seed` (§6.1) with a
distinct per-name domain. Carried blinds that arrive in the note
(`old_balance_blind`, `value_blind`, `asset_id_blind`, `commitment_blind`,
`token_blind`, `user_data_blind`, `balance_blind`) are **not** fresh blinds —
they are `note:<field>` entries (Scalar or Base), which is why `note:` carries
`Scalar`.

**Derived sources** — `derived:<rule>:<slot>[,<slot>…]`: a witness the circuit
itself computes from other slots. This is every `constrain_instance(...)` target
plus private arithmetic (e.g. Pedersen-conservation blinds). The rule table is
closed and maps 1:1 to the zkas opcode families; each rule reuses the SDK crypto
primitives (`poseidon_hash`, `merkle_root`, Pedersen/ec ops, field/scalar
add-subtract) — no per-contract Rust. **Operands are 0-based witness-slot
indices** (`w[i]` below); a forward reference (operand ≥ the slot being bound)
is a parse error. Domain constants are the 7 `DRK_POSEIDON_DOMAIN_*` values
([contract-wasm-type-system.md §A.9](contract-wasm-type-system.md)).

| Rule | zkas derivation |
|------|-----------------|
| `derived:nullifier:<secret>,<id>,<nonce>` | `poseidon(1, w[secret], w[id], w[nonce])` |
| `derived:tx_binding:<txc>,<txn>` | `poseidon(3, w[txc], w[txn])` |
| `derived:leaf:<id>,<contents>,<nonce>,<secret>` | `poseidon(5, w[id], w[contents], w[nonce], poseidon(7, w[secret]))` — the fourth operand is the secret, not the `owner_pub` slot: invariant 5 requires a derived rule's operands to be input slots or earlier derived slots, and `owner_pub` is derived |
| `derived:leaf_increment:<id>,<contents>,<nonce>,<secret>` | `poseidon(5, w[id], w[contents], w[nonce] + 1, poseidon(7, w[secret]))` — produce-side in-circuit nonce increment (HAZOP V1/V2: the produced nonce is a derived value, not a witness), mirroring `derived:leaf` |
| `derived:increment:<a>` | `w[a] + 1` (base field) — the incremented nonce exposed for the produce note |
| `derived:merkle_root:<pos>,<path>,<id>,<contents>,<nonce>` | **parsed but not evaluated** — the prover returns "derived:merkle_root is unsupported — bind the root as note:merkle_root" (`bin/dww/src/prover_impl.rs`). The row's `poseidon(5, …)` is therefore a vocabulary entry rather than a derivation the wallet performs, and the leaf it names is the four-operand one. |
| `derived:owner_pub:<secret>` | `poseidon(7, w[secret])` |
| `derived:token_commit:<asset_id>,<blind>` | `poseidon(2, w[asset_id], w[blind])` |
| `derived:purse_id:<owner_pub>,<asset_id>,<purse_id>` | `poseidon(4, w[owner_pub], w[asset_id], w[purse_id])` |
| `derived:coin:<coin_public>,<value>,<asset_id>,<spend_hook>,<user_data>,<blind>` | `poseidon(4, w[coin_public], w[value], w[asset_id], w[spend_hook], w[user_data], w[blind])` |
| `derived:pedersen_x:<value>,<blind>` / `derived:pedersen_y:<value>,<blind>` | `ec_get_x/y(pedersen(w[value], w[blind]))` |
| `derived:base_add:<a>,<b>` / `derived:base_sub:<a>,<b>` | `w[a] + w[b]` / `w[a] - w[b]` (field) |
| `derived:blind_sum:<a>,<b>` / `derived:blind_sub:<a>,<b>` | `w[a] + w[b]` / `w[a] - w[b]` (scalar) |
| `derived:signature_secret:<secret>,<nullifier>` | `poseidon(7, w[secret], w[nullifier])` |

*Corrected 2026-10-12 (`F-370`).* The table read "closed and maps 1:1 to the
zkas opcode families" while omitting two rules the parser accepts —
`derived:leaf_increment` and `derived:increment` (`DerivedRule::LeafIncrement`,
`DerivedRule::Increment`, `src/sdk/src/prover.rs:86,88`; parsed at
`src/sdk/src/prover.rs:284,285`). Both produce-side nonce derivations are listed
above now, so the "closed … 1:1" claim holds again.

The capability SDK SHALL type-check every binding against the slot's declared
`VarType` and SHALL reject the construction with a typed error barb — never a
fallback — on any arity or type mismatch. This is the write-path dual of the
read path's coverage gate (§2.2): an unbindable circuit is a type error in the
*contract's declarations*. Fix the manifest, not the wallet (§9).

**Public inputs.** The proof's public inputs are the witness slots the circuit
marks with `constrain_instance` — which are the `derived:<rule>` slots above.
The prover computes each by applying the closed `derived:<rule>` table to the
already-bound input witnesses; no per-contract Rust computes public inputs on
the generic path. The circuit constrains the same derivation during synthesis,
so a wrongly-computed derived value fails the proof.

**ρ-calculus trace.** The write path is the Exercise + Create phases of the o-cap
lifecycle ([ocap.md §6.1](ocap.md)); notation per [type-system.md §0](type-system.md):

```
WritePath(cid, action, params) =
  νseed.(
    exercise!(caps, action, params, seed)                       // invoke_contract  (bin/dww/src/lib.rs:1572)
      . resolve!(manifest, cid)                                  // manifest fallback (lib.rs:1617)
      . select!(caps, requiredBarbs)                             // §6.2 barb-cover
      . ( bindInputs!(witness_map, caps, params)                 // note/param/secret/blind/merkle/leaf/tx
          | computeDerived!(rules, bound)                        // derived rules (DAG)
          | extractInstances!(opcodes, bound) )                  // constrain_instance → public inputs
      . createProof!(circuit, seed)                              // Halo2 Proof::create
      . assembleParams!(bound, schema)                           // params assembly (witness-tagged fields)
      . publish!(note!(new_state), nullifier!)                   // Create: produce-side note + nullifier
      . finalize!(fee)                                           // prepare_fee_call → FeeHandoff::finish
  )
```

**Write-path invariants.** The construction SHALL uphold:

1. **Seed discipline** — every blind and proving randomness derives from the shell's `Seed` (§6.1); no step draws ambient randomness or hardcodes a seed.
2. **Barb-cover selection** — `covers(⋃ barbs(caps), requiredBarbs(action))` (§6.2); the selected capability is filtered by `ContractId` + barbs, never `caps[0]`.
3. **Note production (Create)** — a produce-side AEAD note is emitted to the recipient (note_schema fields ← bound values), else the new capability is undiscoverable.
4. **Transaction binding** — the proof binds the real `tx_commitment`/`tx_nonce`, never zero.
5. **Derived-rule DAG** — derived rules form a DAG; a forward-ref/cycle is a parse error.
6. **Public-input declaration** — every `constrain_instance` target is a declared `slot:`/`derived:` entry ([manifest.md](manifest.md)); intermediate-heap targets need the `public_inputs` declaration.
7. **Type preservation** — witness-tagged wire fields bind their declared `VarType` ([contract-wasm-type-system.md §A.6.3](contract-wasm-type-system.md)).
8. **Merkle-triple congruence (T5)** — the `(leaf_position, merkle_path, merkle_root)` triple fed to the circuit SHALL all derive from the **same** per-contract tree `τ_c` (zero-seeded, contract-local, replayed from `chain_blocks` via the `leaf`-marked `[[parameters]]` field). The wallet SHALL return the triple **as a unit** from `get_merkle_proof`; substituting the wallet-local `cap.leaf_position` for the reconstructed contract-tree position mixes two trees and makes `merkle_root(pos, path, leaf) ≠ expected_root` (the L2 proof fails).

#### 6.4.2 Fee_V3: Fee Payment `[domain: mass_balance]`

FeeV3 (function code `0x08`) is the fee payment path — plaintext
`FeeParamsV3` call data (fee-spec.md §14.4). The construction
SHALL adhere to [fee-spec.md §5](consensus/fee-spec.md).

The retained Fee_V3 ZK proof performs Pedersen mass balance verification
(`input_value = output_value + fee`) — consensus-critical, verified during
`accept_block` via WASM. This proves no secret inflation. The fee amount
itself is PLAINTEXT in the call data.

**Barb.** A FeeV3 transaction carries `↓pay-fee` [mass_balance] — exercises a
capability via nullifier, splits value into change + fee. Mempool admission
is a plain `fee >= tier_price` comparison (mempool.md §5.2).

**Call data format.** FeeV3 call data SHALL use `FeeParamsV3` per
[fee-spec.md §5](consensus/fee-spec.md): plaintext `fee: FeeAmount`
(8 bytes LE), `tier: FeeTier` (u8 multiplier 1/2/4), plus the retained
`fee_value_commit` and `tx_nonce` used by the host to verify the retained Fee_V3
mass-balance proof. (`fee_v3_tx_binding` was removed, not moved — OBL-C198.) The wallet constructs `FeeParamsV3` via
the NativeToken client builder (`src/contract/native_token/src/client/fee.rs`).
The call data SHALL contain clear-text fee bytes — the fee is public by design.

**Blinding.** All blinds (value blind, commitment blind, fee blind) SHALL be derived
deterministically from `Seed` (§6.1). The fee blind SHALL be independent — the
commitment `pedersen_commit(fee, fee_blind)` is computed with its own blind, not
zero. The wallet SHALL ensure Pedersen homomorphic balance:
`input_blind = output_blind + fee_blind`.

**Congestion factor.** The fee formula's circuit CF SHALL be the chain-derived
factor, not a value read from the latest block header. The wallet derives it
from its own stored blocks with the shared rule (fee-spec.md FI-WINDOW-7): for
each completed boundary in order, fold the applied `FeeParamsV3.tier` values of
that window into the typed `WindowCounts` and advance the
`FeeWindowSnapshot` it caches. The header `fee_window_flags` remain an advisory
direction signal; `derive_cfs()` on them SHALL NOT be the fee source. Exactness
matters because the fee must meet every node's admission threshold. The cache
is keyed by tip; a reorg (the tip moving backwards) discards it and recomputes
from the wallet's own chain.

**Integration point.** The wallet's fee path in `bin/dww/src/fee_builder.rs` is
`prepare_fee_call(...)`, which returns a `FeeHandoff`, and `FeeHandoff::finish(...)`,
which proves the fee call once the transaction's frame commitment exists. It SHALL use
`FeeV3CallBuilder` (the NativeToken client builder at
`src/contract/native_token/src/client/fee.rs`). The builder SHALL receive the selected
DRKW capability, its Merkle proof (from `capability_proofs`), and its resolved secret
(from `AccountManager`, §4). The builder SHALL NOT construct Merkle proofs manually —
proofs SHALL be retrieved from the wallet's SQLite store.

*Corrected 2026-10-11 (`F-325`).* This named `build_fee_and_finalize_tx()`, and **no
such function exists** — the name survives only in comments in `bin/dww` (`deploy.rs`,
`lib.rs`), which is how it reached this document and stayed. The two-call shape above is
not stylistic: the fee call must exist *before* the transaction's commitment does, so its
proof can bind that commitment (`OBL-C198`), and `FeeHandoff` is what carries it across
that gap.

**The generic manifest leaf obeys the same rule**, and until 2026-10-13 the statement
above reached only the fee. `ManifestContractClient::build` took the commitment over the
call it was building **alone**, so `invoke_contract`'s manifest path produced a leaf proof
bound to `tx_commitment([leaf])` and then assembled a transaction committed over
`[leaf, fee]` — two Poseidon preimages of different arity, which can never agree, so the
node refused the leaf at `tx_binding_mismatch` (`src/linear/src/zk_verifier.rs`). The
manifest path is split the same way the fee path is: `ManifestContractClient::prepare`
assembles the call data and binds the witnesses **without proving**, and
`ManifestCallPlan::prove` takes the commitment the caller derived over the whole call set.
`invoke_contract` prepares the leaf, prepares the fee, takes one commitment over
`[leaf, fee]`, and proves both against it — the order `build_native_transfer` already
used. `ManifestContractClient::build` remains as the one-call special case, correct only
when the transaction carries nothing else.

**Nullifier publication.** The fee input's nullifier SHALL be published in
`Transaction.nullifiers` for mempool double-spend detection.

**Privacy model.** The fee is plaintext — every party sees it:

| Party | What They See |
|-------|--------------|
| Mempool / other validators | Plaintext `fee` + `tier` in `FeeParamsV3` — no commitments to hide behind. |
| Block-producing miner | The same plaintext fee — summed into `total_fees` for FeeCollectV1. |
| Replaying validators | Verify `total_fees == fees_db[height]` (plain u64) — no Pedersen accumulator. |

Full specification: [fee-spec.md §5](consensus/fee-spec.md),
[privacy-model.md §2](privacy-model.md).

**Fee estimation.** The wallet MAY query the mempool for a fee estimate for
a specific transaction (deploy size in kB, ZK circuit complexity, state
transition count). The estimate is advisory — the miner ultimately determines
the actual threshold based on current mempool demand. See [mempool.md §7](mempool.md)
for the fee structure formula.

#### 6.4.3 Tier Selection

Tier selection is a plaintext choice: the wallet sets `FeeParamsV3.tier`
(1/2/4) and the fee either meets the tier price or the transaction is
rejected.

### 6.5 Provisional State: The In-Between

Broadcasting a transaction creates state that is real to the wallet but not yet on the
chain: the transaction is pending, and the capabilities it consumes are spoken-for but
not yet spent. §1 defines `WalletState` as a pure function of confirmed chain blocks; the
write path refines this **without weakening it**:

```
WalletState   = ConfirmedState ⊕ ProvisionalState
ConfirmedState = f(AccountManager, ChainBlocks)      -- §1, unchanged
```

`ConfirmedState` remains exactly the pure function of §1. `ProvisionalState` is a separate,
monotonically-reconciled layer holding pending transactions and reserved capabilities.
The governing invariant:

> **ProvisionalState SHALL NOT mutate ConfirmedState.** Only scanning a block (§2) promotes
> a provisional fact to a confirmed fact. A pending transaction that confirms collapses
> into `ConfirmedState` (its outputs discovered by scan, its inputs' nullifiers observed);
> a pending transaction that is dropped is discarded, and its reservations are released.

**Capability spend-state lifecycle.** Each held capability SHALL carry a spend-state
(`CapStatus` enum, `bin/dww/src/capability.rs`):

```
NULL ──broadcast──▶ Pending ──nullifier on-chain──▶ Processing ──100 blocks──▶ Spent
  ▲                     │
  │                     └───100 blocks, no nullifier──▶ NULL (never mined)
  └──────────────────────────────────────────────────────┘
```

- **Pending** (`CapStatus::Pending`): Transaction broadcast to mempool. Capability excluded
  from selection via the capability status filter. Set by `mark_tx_exercise()`
  (`lib.rs:1381-1440`) at broadcast time. Reverts to NULL if `MEMPOOL_WINDOW` (100 blocks)
  passes without the nullifier appearing on-chain (`expire_pending_caps()`,
  `lib.rs:1442-1476`).

- **Processing** (`CapStatus::Processing`): Nullifier observed on-chain via scan. Under
  `CONFIRMATION_DEPTH` (100 blocks) of maturity. Excluded from selection. Set by
  `mark_revoked()` during `match_nullifiers()` in the scan path.

- **Spent** (`CapStatus::Spent`): Fully confirmed — nullifier has been on-chain for
  ≥100 blocks. Permanently unspendable. Advanced from Processing by
  `check_confirmations()` during scan-time reconciliation.

- **Fallback:** Pending caps whose transactions were never mined (mempool eviction,
  competing block) are cleared back to NULL after `MEMPOOL_WINDOW` expires. This
  mirrors the mempool's own timeout (3600s / ~30 blocks) with a generous margin.

The `revoked` field on `CapRecord` is derived from status: `revoked == (status IS Processing OR status IS Spent)`.
Startup integrity repair (`check_status_revoked_consistency()`) auto-corrects any divergence
between the two representations after a crash.

**Transaction status lifecycle.** Each transaction the wallet builds SHALL carry a status:

```
Built ─▶ Broadcast ─▶ Pending ─▶ Mined ─▶ Confirmed(≥N)
                          │
                          └────────────▶ Dropped / Replaced
```

Transitions are driven by two observers: (a) mempool observation — the node-side
in-between, [mempool.md](mempool.md) — advances `Broadcast → Pending` and detects
`Dropped`; (b) block scan (§2) advances `Pending → Mined → Confirmed` and, on
confirmation, reconciles the consumed capabilities to `Spent` and discovers the produced
ones. A terminal `Dropped` SHALL release the transaction's reservations
(`Reserved → Unspent`).

**Current implementation status (2026-12-16):** this lifecycle is not implemented.
`bin/dww/wallet.sql` has no pending-transaction table and the code has no
transaction-status type or store for `Built`/`Broadcast`/`Pending`/`Mined`/
`Confirmed`/`Dropped`/`Replaced`; only the per-capability `CapStatus` is tracked.
The transaction-status transitions and drop/reservation release described here are
an open gap, not current behaviour.

The store backing `ProvisionalState` that is implemented is the provisional capability
spend-state (`held_capabilities.status`), which extends §3's data stores; the
pending-transaction record described above is specified but not implemented. These are
provisional and hold no confirmed authority; authority still flows only through name
possession (§4) realized on-chain.

### 6.6 Formal Properties

The write path's construction is subject to the soundness obligations of §7.8:
`construct_sound` (the built proofs inhabit L_{r,s}), `construct_deterministic` (equal
selection and `Seed` yield the same Lean `Transaction` value — determinism, not
byte-identity; the model has no encoder), and `nullifier_completeness`
(every consumed capability's nullifier is published). **§7.8 states a fourth, and this list named
three until 2026-09-24**: `scoped_derivation` — a key derived for one contract instance is not
usable in another (`KeyScope.lean`, and `type-system.md` §7.3's third compiler-enforced invariant).
It belongs on this list because the write path is what *derives* the per-instance key. Transaction
*authentication* — that no unverified transaction is ever admitted to the mempool or accepted into a
block — is a consensus invariant specified in [mempool.md](mempool.md) and enforced at both mempool
admission and block acceptance.

## 7. Soundness

The wallet's type construction is formalized and verified in the Lean4
calculus of constructions at `proofs/lean/src/DarkFi/Capability/Wallet.lean`.
All theorems are proved with zero `sorry`. That is not the same as being proved from nothing: 6 assumptions are declared in `proofs/lean/src/DarkFi/Axioms.lean` (`HashOps.poseidon_hash_output`, `HashOps.poseidon_collision_resistance`, `pallasPrime`, `coinbase_blind`, `aead_open`, `aead_key_committing`), and each theorem's `@[axiom_budget]` records how many of them its proof depends on.

### 7.1 Soundness Theorem

`walletConstruct_sound`: If `walletConstruct primitives resource action`
returns `some ct`, then `ct` is a valid `CapabilityType` — the composed
barbs of the primitives cover the resource's required barbs. The proof
extracts the `coversBarbs` field from the constructed type.

**Read that for what it is, because the name overstates it.** `walletConstruct` *is*
`if h : r.requiredBarbs ⊆ compose primitives then some { ‥, coversBarbs := h } else none`, so this
theorem unfolds the `if` and returns its own hypothesis: its content is the definition, and its
budget of 0 is the honest reading — nothing outside the branch is used. It is the name §6.2's
write path cites the read path's coverage guarantee by. It is not evidence that construction is
sound beyond barb coverage, because barb coverage is all a `CapabilityType` carries. The
statement with a condition in it is `walletConstruct_rejects_emptyPrimitives` (§7.6).

### 7.2 Completeness Theorem

`walletConstruct_complete`: If a `CapabilityType` exists for primitives
`p`, resource `r`, and action `s`, then `walletConstruct p r s` returns
`some` (not `none`). The proof rewrites the primitives list and uses
the existing `coversBarbs` proof.

### 7.3 Primitive Preservation

`walletConstruct_preservesPrimitives`: The primitives in the returned
capability type are exactly the primitives passed to the constructor.
No primitives are lost, modified, or added during construction.

### 7.4 Determinism and Idempotence

`walletConstruct_deterministic`: `walletConstruct` returns the same capability type on equal
arguments — `f x = some ct1 → f x = some ct2 → ct1 = ct2`, which holds of every function and is
closed by rewriting with the first hypothesis and injecting.

This section used to call it "the type-level expression of the wallet's pure function property
(§1)". It is not that, and the difference is the §1 property's whole content: `walletConstruct`
takes neither a `Seed` nor wallet state, so this theorem says nothing about an exercise being
byte-deterministic. §7.8 is where the two claims that *would* say it are recorded — and **they are
discharged**, as §7.8 states per obligation: `construct_deterministic` and `construct_sound` are in
`proofs/lean/src/DarkFi/Capability/WritePath.lean`. This sentence read "*and they are
un-discharged*" until 2026-09-24, when the write-path unit landed them; the correction is kept here
because this is the paragraph a reader arrives at to learn why §7.4's theorem is not the §1
property, and it was the last place still saying the §1 duals did not exist. What is **still** unmet
about §1 is a different thing, and it is not these two theorems: the model has no encoder for the
wallet state, so "byte-identical" has no bytes to be identical — `proofs/lean/README.md`'s
honest-scope entry records it, and until an encoder exists §1's purity claim is a claim about `Nat`s
rather than about bytes.

`walletConstruct_idempotent`: **DELETED.** Its statement was
`walletConstruct p r s = walletConstruct p r s` — `x = x`, proved by `rfl`. The sentence this
citation used to carry ("repeated construction from the same inputs yields identical results —
trivially true by referential transparency") was already correct about *why* it was vacuous, which
is the right way round: determinism is a property of `walletConstruct` being a `def`, not a theorem
about it, and a `def` needs no proof of equal-on-equal-arguments.

### 7.5 Concrete Constructibility

**Four** concrete proofs verify that the wallet can construct real capability types:

- `nativeTokenTransfer_constructible`: from `[SecretKey, Commitment, Nullifier, ContractId, FuncId, AssetId, MerkleNode]`
- `daoVote_constructible`: same primitives, different resource
- `tenderBid_constructible`: `[SecretKey, Commitment, Nullifier, ContractId, FuncId, AssetId, MerkleNode, DLEqProof]` — **eight** primitives, not the same seven. `tenderResource.requiredBarbs` includes `↓prove`, which only `DLEqProof` carries, so the seven-element list returns `none`.
- `coinbaseClaim_constructible`: `[SecretKey, Commitment, Nullifier, ContractId, FuncId, AssetId, MiningRecipient]` — the `↓mine` barb comes from `MiningRecipient`.

The list said three until 2026-09-24 and described the tender row as "same primitives", which was
the defect `tenderBid_constructible`'s own docstring records having fixed in the Lean: the
seven-element call was `none` and the claim `… ≠ none` was **false**. The Rust
`wallet_construct` cannot construct the tender type at all — `Primitive` has no `DLEqProof`
variant (`src/sdk/src/capability.rs:276-287`) — so this theorem's counterpart there does not
exist; see §7.9.

### 7.6 Failure Case

`walletConstruct_rejects_emptyPrimitives`: If no primitives are provided
and the resource requires non-empty barbs, construction correctly returns
`none`. The wallet does not fabricate capabilities from nothing.

### 7.7 Lean4 Source

The wallet's verified layer, by module — this section used to name `Wallet.lean` alone and tell the
reader to run `lake build`, which was wrong twice over: that file is the type-construction module and
not the write path (§7.8), and a bare `lake build` builds "the default facet of the root package", which
for this package is **nothing at all** — it exits 0 without compiling a single module, so the
instruction was not a verification instruction.

- `Capability/Types.lean`, `Capability/Composition.lean` — the primitive and capability type system
  §7.1–§7.6 are about, including the fourteen `CapabilityType`s of §7.5.
- `Capability/Wallet.lean` — `walletConstruct` and the theorems of §7.1–§7.6.
- `Capability/Selection.lean` — §6.2's coverage predicate, its exclusion, and the refutation §6.2 asks
  for.
- `Capability/WritePath.lean` — §6.1/§6.3's `f`, and §7.8's three obligations by name.
- `Capability/WalletState.lean` — §1's confirmed state as a fold over chain blocks, §6.5's
  `WalletState = ConfirmedState ⊕ ProvisionalState` with its governing invariant, the capability
  spend-state lifecycle, and §6.4.0's commitment-tree obligation as a divergence.
- `Capability/KeyScope.lean` — §7.3's scope restriction (`derive_instance`).
- `Capability/Exercise.lean` — the consume+create transition, and `nullifier_completeness` on
  `PublicState` (its transaction form is `WritePath.lean`'s).
- `Capability/PerContractTree.lean` — the per-contract tree's position shift.
- `Net/Receive.lean` — the receive path's decrypt step, whose soundness is an assumption in
  `Axioms.lean` rather than a property of its own `if` (§2.1).

**To type-check it**, from the repository root:

```bash
scripts/lean-build.sh build DarkFi Transcribed CircuitIndex
python3 script/check_lean_axioms.py
```

The first is not a convenience wrapper: it is the cgroup memory ceiling whose absence froze this host on
2026-09-24, and every Lean invocation in this tree goes through it. **It names three libraries, not
two**: `CircuitIndex` (the `(r, s) ↦ circuit` index `CircuitDerivable` now carries) is a `lean_lib` of
its own because it imports `Transcribed`, so a command naming only the first two would check a
theorem about a module it never built — which is what this block did for a few hours after
`CircuitIndex` landed. The second command prints the assumption boundary — each theorem's
`@[axiom_budget]` against what `Lean.collectAxioms` reports — and fails on a disagreement. See
`proofs/lean/README.md`.

### 7.8 Write-Path Obligations (Exercise)

The write path (§6) is subject to the following obligations — the exercise-time duals of
§7.1, §7.4, and the nullifier discipline. **All four are DISCHARGED as of 2026-09-24**, and this
section states each one's file because the grouping it used to have was wrong in both directions:
it said all three "are to be discharged in `proofs/lean/src/DarkFi/Capability/Wallet.lean`", where
one had already been discharged elsewhere and the other two did not belong — `Wallet.lean` models
*type construction* (§7.1/§7.4), not the write path.

- **`nullifier_completeness`** — **DISCHARGED twice, in two forms, and neither in `Wallet.lean`.**
  On the *public state*: `proofs/lean/src/DarkFi/Capability/Exercise.lean` — for every input of an
  `Exercise`, its nullifier is in the post-apply spent set, the property the mempool relies on for
  double-spend detection ([mempool.md](mempool.md)). On the *transaction*, which is the form §6.3
  step 4 needs: `proofs/lean/src/DarkFi/Capability/WritePath.lean` — for every selected capability,
  its nullifier is in `Transaction.nullifiers`. Its dual is discharged in the same `Exercise.lean`:
  `create_completeness` — every output commitment of an exercise is in the post-apply recognized set
  — beside `recognized_monotone` and `consume_and_create_are_independent`. Before that the create
  side was not modelled at all: `Exercise.outputs` was a dead field and `applyExercise` read neither
  it nor anything derived from it, so a module named for Exercise+Consume modelled Consume alone.
- **`construct_sound`** — **DISCHARGED**: `WritePath.lean`, `construct_sound`. If
  `f(SelectedCapabilities, Action, Params, Secrets, Seed)` returns a transaction, the proofs it
  carries inhabit the predicate language L_{r,s} of the action's capability type; equivalently, the
  composed barbs of the selected capabilities cover the action's `requiredBarbs` (§6.2). What is
  mechanized is the half a `CapabilityType` carries — barb coverage — and the theorem is derived
  **from** `walletConstruct_sound` rather than restating its own branch; the ZK premise is
  `CircuitDerivable.noFreeInstances` in `Capability/Inversion.lean` (supplied for twelve pairs
  by `CircuitIndex.lean`), not a declaration in `Axioms.lean`; `WritePath.lean`'s module note says
  the ZK premise is outside it.
- **`construct_deterministic`** — **DISCHARGED**: `WritePath.lean`, `construct_deterministic`. Given equal `SelectedCapabilities` and `Seed`, `f` returns the same Lean `Transaction` value (determinism, not byte-identity: `WritePath.Transaction` has no encoder, as `proofs/lean/README.md`'s honest-scope section records; §0.1.5's seed rule is the same obligation in the form the *code* can be checked against). It is stated over two calls that share the selection and the `Seed` and differ in
  everything else, which is the content §7.4's trivial form lacks, and it is paired with two
  witnesses that keep it from being vacuous: `params_are_not_read` (nothing but the selection and the
  seed reaches the transaction, so §6.1's "the capability is NEVER in the params" is checkable) and
  `seed_changes_the_binding` (the seed is load-bearing, so "derive the randomness from `Seed`" is not
  satisfied by a constant). Dual of `walletConstruct_deterministic` (§7.4), which as §7.4 now records
  is not that property.
- **`scoped_derivation`** — **DISCHARGED**: `proofs/lean/src/DarkFi/Capability/KeyScope.lean`,
  `scopeRestriction` (with `scopeRestriction_is_false_for_unscopedDerive` as its falsifier — the same
  statement with the scope arguments dropped is *false*, which is what makes the model's `deriveInstance`
  load-bearing). `type-system.md` §7.3's scope restriction ("a `SecretKey` derived for contract
  instance `A` SHALL NOT be usable in contract instance `B`") was previously not modelled at all —
  before 2026-09-24 the only occurrence of `derive_instance` in the whole proof tree was a comment.

They are drafted where the *write path* is modelled — `Selection.lean` for §6.2's predicate,
`WritePath.lean` for §6.1/§6.3/§0.1.5, `KeyScope.lean` for §7.3 — not in `Wallet.lean`, which models
type construction alone. That placement is the reason this section states a file per obligation.

### 7.9 Constructibility Is Not Universal, and the Rust Is Narrower

Two facts a reader of §7.5 needs, both measured:

- **Lean proves constructibility for more types than the wallet can construct.** Of the fourteen
  `CapabilityType`s in `Composition.lean`, Rust's `wallet_construct` returns `None` for four,
  because `Primitive` (`src/sdk/src/capability.rs:276-287`) has no variant carrying the barb they
  need: `tenderBidType` (`DLEqProof`), `bridgeDepositType` (`BridgeAddress`,
  `ChainDepositProof`), `bridgeWithdrawType` (`BridgeAddress`, `BridgeCapNullifier`,
  `DLEqProof`) and `oracleOperatorType` (`DLEqProof`). `contrib/primitive_barbs_diff.sh` reports
  the seven model-only primitives and passes, because a model-only type is not a violation there;
  the consequence for *constructibility* is this section's, and until 2026-09-24 **nothing
  mechanized it** — it was read off two files by hand. It is now a gate:
  `contrib/capability_type_diff.sh` extracts the `CapabilityType` defs, the Rust test module's
  positive `wallet_construct` calls and the Python model's capability tables, joins them on
  `(resource, action)` and reports exactly this section's three verdicts per pair
  (`agree` / `Rust-unconstructible` / `untested`), with the absent five declared and the
  declaration staleness-checked. Wired into `scripts/run-all-tests.sh`. The five it reports are
  these four plus `purseDepositType`, which is constructible in Rust and untested; register row
  `OBL-T17`.
- **The Rust test module claimed more than it has.** `src/sdk/src/capability.rs:509-510` says
  "Every construction that is proved in Lean4 must also succeed here" and tests nine of the
  fourteen; `purseDepositType` is constructible in Rust and untested. *(The citation here read
  `:498-499` until 2026-09-24, when the line moved; the gate above now checks this claim rather
  than leaving it to a reader.)*

## 8. References

- **[Type System Specification](type-system.md)** — Primitive types, behavioral positions, invariants.
- **[O-Cap: Emergent Types](ocap.md)** — Capability type construction from primitives.
- **[Manifest System](manifest.md)** — Contract type declarations.
- **[Mempool: The Pending-Transaction Pool](mempool.md)** — Verified admission, the node-side in-between, observability.
- **[Genesis Contracts](genesis.md)** — Capability primitive layer.
- **[Contract Trust Model](contract-trust-model.md)** — WASM verification, attestations, caveat emptor.

## 9. Design Lesson: Scan Path Discipline

The wallet has exactly **one** bespoke scan path: NativeToken (Path 1). This is
not a precedent. It is an exception justified by NativeToken's unique role as the
consensus-critical asset (block rewards, fee payment, supply audit).

Every other contract — including all genesis contracts — SHALL work through the
**generic Path 2**: AEAD decryption → manifest resolution → barb composition →
`wallet_construct` → `TypedCapability`. Adding a second bespoke scan path breaks
the wallet's design as a generic capability construction engine.
Any pull request adding a second bespoke scan path SHALL be rejected
without review — the fix is always in the contract's type definitions,
never in the wallet.

**Why this matters:** The wallet.md spec states "Adding support for a new contract
requires zero wallet code changes." If a contract seems to need a bespoke scan
path, one of two things is wrong:

1. **The contract's types are under-specified.** If primitives are raw
   `pallas::Base` instead of typed `Nullifier`/`PublicKey`/`ContractId`, the
   generic machinery cannot resolve them. Fix the types, not the wallet.

2. **The barb composition is invalid.** If `wallet_construct` returns `None`,
   the primitives don't cover the required barbs. This is a type error — the
   contract's design is at fault, not the wallet's.

**Example (Box):** Box is "the linear o-cap delegation primitive." But from the
wallet's perspective, Box is simply a specific barb composition:
`{SecretKey, Nullifier, ContractId, FuncId, MerkleNode}` covering
`{spend, nullify, dispatch, gate, proveInclusion}`. The wallet's generic
`wallet_construct` handles this without any Box-specific code. The name "Box"
is documentation — it tells humans the *intent*. The *type* is fully determined
by the primitives.

**Enforcement:** Before merging any change that adds a contract-specific branch
to `bin/dww/src/scan.rs`, verify that the contract cannot work through the
generic Path 2. The fix is always to tighten the
contract's type definitions, not to add wallet code.
