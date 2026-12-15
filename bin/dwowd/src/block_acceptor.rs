/* This file is part of DarkWow
 *
 * Copyright (C) 2020-2026 Dyne.org foundation
 *
 * DarkWow is a tool for people and nations to establish sovereignty
 * according to human rights law. See the UN Declaration on the Rights
 * of Indigenous Peoples and associated documents:
 * https://documents.un.org/doc/undoc/gen/g26/031/70/pdf/g2603170.pdf
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Single unified block acceptance path.
//!
//! Spec: sync-protocol.md §1 (BlockSink = `accept_block`), §19 (heaviest-chain fork
//! selection: `activate_best_chain` + `rollback_cumulative_commit` + contracts-tree
//! `CBlockUndo` atomic commit).
//!
//! Every block enters the chain through exactly one function. The five entry
//! points (built-in miner, stratum, mm_rpc, miner_rpc, P2P broadcast) differ
//! only in how they *obtain* the block and VM — not in how they *accept* it.
//!
//! Design principle: one module, one responsibility. This module owns the
//! accept-or-reject decision. No other module duplicates this logic.

use std::sync::Arc;

use dwow_chain::{Block, BlockConnectOutcome, CChainState, UncleBlock};
use dwow_core::Result;
use dwow_sdk::blockchain::{BlockHeight, BlockTarget, SupplyAmount};

use dwow_chain::execution::execute_block;
use dwow_chain::proof_of_token_balance;

/// Local wall-clock seconds for the node-local future-timestamp policy.
///
/// This reads the clock, so it is used only by admission policy — never by
/// consensus validation (`validation::check_future_timestamp` takes the clock as a
/// parameter for the same reason). See [`check_block_future_timestamp`].
fn local_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Refuse a block whose timestamp is more than `MAX_FUTURE_SECS` ahead of the local
/// clock.
///
/// Node-local policy, not a consensus rule: it is enforced at the two boundaries
/// that admit a new block — [`accept_block_with_mempool`] for normal relay, sync and
/// RPC entry, and [`activate_best_chain`] for every competing fork block before any
/// disconnect. The relay and pull-sync call sites also run the check earlier as a
/// cheap pre-VM filter.
fn check_block_future_timestamp(block: &Block) -> Result<()> {
    dwow_chain::validation::check_future_timestamp(
        block.header.timestamp,
        local_now_secs(),
        dwow_chain::validation::MAX_FUTURE_SECS,
    )
    .map_err(|e| {
        dwow_core::Error::Custom(format!(
            "Block {} rejected by future-timestamp policy: {e}",
            block.header.height
        ))
    })
}

/// Accept a fully-validated block into the chain.
///
/// This is the **single** block acceptance path. All five entry points
/// (built-in miner, stratum, mm_rpc, miner_rpc, P2P broadcast) call this
/// function after they have obtained a block and a RandomX VM.
///
/// # Pipeline
///
/// 1. **Proof of token balance** — verifies per-block mass balance:
///    `Σ outputs + burns + fees == Σ inputs`. Rejects blocks with
///    hidden inflation beyond the coinbase.
///
/// 2. **WASM execution** — runs contract calls including `pow_reward_v1`
///    for the coinbase. Persists `TOTAL_SUPPLY`, `CUMULATIVE_VALUE_COMMIT`,
///    and `CUMULATIVE_BLIND` to the contracts sled tree via the overlay.
///
/// 3. **Read cumulative state from overlay** — before aggregation, reads
///    the cumulative supply values from the WASM execution overlay and
///    builds a `CumulativeSupplyEntry` for the supply_chain tree.
///
/// 4. **Overlay aggregation** — converts the WASM execution overlay
///    (`SledTreeOverlay`) into a `sled::Batch` for atomic commit.
///
/// 5. **Atomic commit** — commits the block, its contract state overlay,
///    the supply_chain entry, consensus updates, commitment_set, and nullifiers
///    in a single atomic sled transaction. No post-commit mirror needed.
///
/// # Errors
///
/// Returns `Err` if any step fails. The caller should not retry with the
/// same block — the block is invalid and should be discarded.
/// The coinbase's plaintext `PoWRewardV1` parameters, if this transaction list carries them.
///
/// One source of truth for the coinbase call's layout: `accept_block` uses it to enforce the
/// coinbase's bindings, and the test block builders use it to set `header.miner` to the key the
/// coinbase note commits to — which `accept_block` requires them to match. Keeping both sides on
/// this one function is what stops the builders from drifting from the rule again.
pub(crate) fn pow_reward_params(
    txs: &[dwow_chain::Transaction],
) -> Option<dwow_native_token_contract::model::PoWRewardParamsV1> {
    let pow_selector = dwow_native_token_contract::NativeTokenFunction::PoWRewardV1 as u8;
    txs.first()
        .and_then(|tx| tx.contract_calls.first())
        .filter(|c| c.data.first() == Some(&pow_selector))
        .and_then(|c| dwow_native_token_contract::model::PoWRewardParamsV1::decode(c.data.get(1..).unwrap_or(&[])).ok())
}

/// Accept a block for a caller that holds a mempool — the five production entry points.
///
/// Identical to [`accept_block`] except that a reorg triggered *inside* this call returns the displaced
/// blocks' transactions to `mempool` (`OBL-C44`). The two are one implementation: this is the body, and
/// `accept_block` is the same call with `None`, so no acceptance rule exists in two places.
///
/// The split is deliberate. A mempool parameter cannot be defaulted in Rust, so the alternative was
/// either 39 call sites threading a value they do not have (the test harnesses and genesis all pass
/// `None`) or this: the handle is threaded exactly where one exists, and the name at each call site says
/// whether the caller has one.
pub fn accept_block(
    chain_state: &CChainState,
    block: &Block,
    uncles: &[UncleBlock],
    vm: &Arc<std::sync::Mutex<randomx::RandomXVM>>,
    target: BlockTarget,
    fee_estimator: Option<&std::sync::Arc<dwow_chain::fee_estimator::FeeEstimator>>,
) -> Result<BlockConnectOutcome> {
    // No mempool: a reorg triggered inside this call returns no transactions to anybody, which is what a
    // test harness and genesis both want — neither has a mempool to return them to.
    accept_block_with_mempool(chain_state, block, uncles, vm, target, fee_estimator, None)
}

pub fn accept_block_with_mempool(
    chain_state: &CChainState,
    block: &Block,
    uncles: &[UncleBlock],
    vm: &Arc<std::sync::Mutex<randomx::RandomXVM>>,
    target: BlockTarget,
    fee_estimator: Option<&std::sync::Arc<dwow_chain::fee_estimator::FeeEstimator>>,
    mempool: Option<&dwow_mempool::MempoolPtr>,
) -> Result<BlockConnectOutcome> {
    // Node-local future-timestamp policy at the admission boundary for a new
    // block. Relay, pull sync, RPC and genesis all arrive here; the relay and
    // pull-sync callers also run it earlier as a cheap pre-VM filter. Reorg
    // competing blocks do not pass through this function and are covered by
    // `activate_best_chain` below.
    check_block_future_timestamp(block)?;
    // The whole apply — WASM execution, commit, and any reorg it triggers — is
    // serialized by the apply lock, so an execution cannot read a cumulative
    // singleton while a reorg rewrites it (OBL-C269).
    let _apply = chain_state.lock_apply();
    accept_block_locked(chain_state, block, uncles, vm, target, fee_estimator, mempool)
}

/// The body of [`accept_block_with_mempool`], for callers that already hold the
/// apply lock (the reorg reconnect path and the recursive re-accept).
fn accept_block_locked(
    chain_state: &CChainState,
    block: &Block,
    uncles: &[UncleBlock],
    vm: &Arc<std::sync::Mutex<randomx::RandomXVM>>,
    target: BlockTarget,
    fee_estimator: Option<&std::sync::Arc<dwow_chain::fee_estimator::FeeEstimator>>,
    mempool: Option<&dwow_mempool::MempoolPtr>,
) -> Result<BlockConnectOutcome> {
    // 1. Proof of token balance — no hidden darkw minting beyond the coinbase.
    // 0. Phase 0 structural validation — cheapest check first.
    // Per formal guardrail: VALID_COINBASE rejects blocks with missing,
    // misplaced, or null coinbase before any expensive validation.
    dwow_chain::validation::validate_block_structure(block)
        .map_err(|e| dwow_core::Error::Custom(format!("Block {} structure invalid: {}", block.header.height, e)))?;
    tracing::debug!(target: "block_acceptor", "structure validated");

    // 0.1 Genesis admission — the chain's identity is the compiled-in pin.
    // Every path that can adopt a genesis (pull sync, block broadcast, the miner
    // RPCs) reaches the store through this function, so the pin is enforced at
    // the boundary rather than at one caller. `init_genesis` reaches it too: the
    // authority's own creation must satisfy the same pin. The check is by height,
    // not by local height: a node that already holds genesis can also be handed a
    // second genesis at the tip, which the competing-at-height path would store
    // and a height-2 extension could then make canonical. Before this check the
    // broadcast rail accepted a height-1 block with no pin comparison, which let
    // a peer install a forged genesis and the genesis-authorized contracts
    // (safety.md §13).
    if block.header.height == BlockHeight::GENESIS {
        let genesis_hash = {
            let guard = vm.lock().unwrap_or_else(|e| e.into_inner());
            block
                .hash_with_vm(&guard)
                .map_err(|e| dwow_core::Error::Custom(format!("genesis hash failed: {e}")))?
        };
        crate::check_genesis_pin(genesis_hash.as_bytes(), "accepted")?;
    }

    // 0.2 Uncle validation — HAZOP F5: check_uncles() was dead code (zero
    // non-test callers). Wire it into the acceptance path after structural
    // validation, before expensive WASM execution. 5 checks enforced:
    // max count, merkle root (recomputed above), per-uncle proof+PoW (with
    // the uncle's own randomx_key — P2-9-4), depth, cross-block dedup.
    if !uncles.is_empty() {
        let (expected_root, proofs) = dwow_chain::build_uncle_merkle(uncles);
        if expected_root != block.header.uncle_merkle_root {
            return Err(dwow_core::Error::Custom(format!(
                "Block {} uncle merkle root mismatch: computed {:?}, header has {:?}",
                block.header.height, expected_root, block.header.uncle_merkle_root
            )));
        }
        // HAZOP H25 fix: collect existing uncle hashes from sled for cross-block dedup.
        // Previously always empty — uncles could earn rewards across multiple blocks.
        // Fails the block on a malformed or unreadable key rather than deduping against a padded guess
        // (register OBL-C27): the alternative is silently accepting a second reward for one uncle or
        // refusing an honest one, and this is the only caller.
        let existing_keys: std::collections::HashSet<[u8; 32]> =
            chain_state.stored_uncle_hashes().map_err(|e| {
                dwow_core::Error::Custom(format!(
                    "Block {} uncle set unreadable: {e}",
                    block.header.height
                ))
            })?;

        // Each uncle's PoW is judged against the target that was in force at the
        // UNCLE's own height — not this block's target. The target is recomputed
        // every block from a sliding timestamp window, so using the current
        // target would reject honest uncles mined a few blocks earlier, and would
        // make which stale work is payable a function of the current target.
        let mut uncle_targets: Vec<BlockTarget> = Vec::with_capacity(uncles.len());
        for uncle in uncles {
            let target = chain_state
                .block_target_at(uncle.header.height)
                .map_err(|e| dwow_core::Error::Custom(format!(
                    "Block {} uncle at height {}: target lookup failed: {e}",
                    block.header.height, uncle.header.height
                )))?
                .ok_or_else(|| dwow_core::Error::Custom(format!(
                    "Block {} uncle at height {} has no target on this chain — \
                     its PoW cannot be validated",
                    block.header.height, uncle.header.height
                )))?;
            uncle_targets.push(target);
        }

        dwow_chain::validation::check_uncles(
            uncles,
            &proofs,
            &block.header.uncle_merkle_root,
            block.header.height,
            &uncle_targets,
            &existing_keys,
        ).map_err(|e| dwow_core::Error::Custom(format!(
            "Block {} uncle validation failed: {}", block.header.height, e
        )))?;
    }

    // 0.5 Block size — deliberately NOT checked here.
    //
    // A `MAX_BLOCK_SIZE` byte gate stood at this point until 2026-09-25. It is
    // removed, not re-sized: the number had no derivation (it entered in a bulk
    // commit whose message reads only "Add 4 MB size cap on block decode"), its
    // cited authority "L1 barrier #7" exists in no document in this repository,
    // and it measured `serde_json::to_vec(block)` — a JSON length ~3.6x the
    // canonical one — against a constant defined as the *serialized* size, so
    // the quantity compared and the quantity named were different things.
    //
    // The consequence was not theoretical. It rejected a legitimate
    // contract-deployment block at height 2 with the message "Block at height 2
    // is 9209523 bytes — within 1% of MAX_BLOCK_SIZE 4194304", whose two numbers
    // are JSON bytes and binary bytes and which therefore describes a block 2.2x
    // over the limit as being "within 1%" of it.
    //
    // The gate's own comment said "MAX_BLOCK_SIZE is a DOS gate, not a consensus
    // rule" while this function used it to *reject* blocks. A node-local resource
    // policy that decides acceptance is a consensus rule, and two nodes with
    // different policies would refuse each other's blocks. A block's resource
    // bound is `BLOCK_GAS_LIMIT`, enforced during execution
    // (`dwow_chain::execution`, `BlockGasLimitExceeded`) — **but not at genesis**,
    // which this comment claimed until the adversarial audit read the code. Genesis
    // deployment transactions are routed around the gas-accounted job loop
    // (`execution.rs`: `if is_genesis && is_genesis_deployment_tx(tx) { continue; }`)
    // and `apply_genesis_deployments` performs no gas check at all. Genesis's
    // integrity is the pinned hash, not a resource bound — which is exactly why the
    // deleted `height != GENESIS` size exemption was not covered by anything.
    //
    // There is no block size cap. If one is ever introduced it is decided from
    // testing — a measured payload distribution against a measured node capacity
    // — and it is specified in `doc/src/arch/consensus/consensus.md` ("Block and
    // Payload Size") before it appears in code.

    proof_of_token_balance::verify_proof_of_token_balance(block)
        .map_err(|e| dwow_core::Error::Custom(format!("Block {} proof of token balance failed: {}", block.header.height, e)))?;
    tracing::debug!(target: "block_acceptor", "token balance verified");

    // 2. Stage 1 PoW — verify hash meets target BEFORE expensive WASM execution.
    // Monero merge-mined blocks skip native RandomX (the PoW comes from the
    // Monero chain) but MUST carry a valid coinbase Merkle proof.
    match &block.header.pow_source {
        dwow_chain::PowSource::Monero(monero_data) => {
            // HAZOP C6 fix: verify the Monero-side coinbase Merkle proof.
            if !monero_data.is_coinbase_valid_merkle_root() {
                return Err(dwow_core::Error::Custom(format!(
                    "Block {} Monero coinbase Merkle proof invalid",
                    block.header.height
                )));
            }

            // OBL-C80: the receipts alone are self-referential. The aux-chain proof must bind the
            // Monero coinbase to *this* DarkWow block's job; this is the consensus half, and it is
            // pure/local, so it runs on every entry point.
            dwow_chain::monero::verify_aux_pow_binding(block, monero_data).map_err(|e| {
                dwow_core::Error::Custom(format!(
                    "Block {} AuxPoW binding invalid: {e}",
                    block.header.height
                ))
            })?;

            // OBL-C67: the node-local admission policy. The receipts above prove only that our aux
            // hash sits in a coinbase of *some* serialized Monero block, so this asks a Monero node
            // whether the block the proof describes exists there, at the configured depth.
            //
            // It belongs HERE and not in `check_pow_stage`/`check_block_header`/`connect_block`:
            // the answer depends on another chain, so it is not a pure function of local data and
            // cannot be a consensus rule (`OBL-C66` makes the same argument for settlement). This
            // path is the node's own admission decision, reached by all five entry points.
            //
            // Fail closed on every failure to confirm, including a transport error — that is the
            // register's decision ("admits only if monerod confirms"), and the operator opts into
            // its cost by setting `monerod_url`.
            let finality = &chain_state.finality_config;
            match finality.monerod_url.as_deref() {
                Some(url) => {
                    dwow_chain::monero::verify_monero_powdata(
                        monero_data,
                        Some(url),
                        finality.monero_min_confirmations,
                    )
                    .map_err(|e| {
                        dwow_core::Error::Custom(format!(
                            "Block {} rejected by the Monero admission policy: {e}",
                            block.header.height
                        ))
                    })?;
                }
                None => {
                    // The default. A node that cannot check the Monero chain refuses a merge-mined
                    // block rather than admitting it on the self-referential receipts. An operator
                    // who has independently verified the p2pool flow can opt out explicitly with
                    // `accept_unverified_merge_blocks = true`; no shipped network config does.
                    if !finality.accept_unverified_merge_blocks {
                        return Err(dwow_core::Error::Custom(format!(
                            "Block {} is merge-mined and no `monerod_url` is configured; refusing \
                             unless `accept_unverified_merge_blocks` is set (OBL-C80)",
                            block.header.height
                        )))
                    }
                    tracing::warn!(
                        target: "block_acceptor",
                        "[ACCEPT] Block {} is merge-mined and no `monerod_url` is configured; \
                         the node is accepting it because `accept_unverified_merge_blocks` is set. \
                         The AuxPoW binding is checked, but the Monero chain is not.",
                        block.header.height
                    );
                }
            }
        }
        _ => {
            let block_hash = {
                let guard = vm.lock().unwrap_or_else(|e| e.into_inner());
                block
                    .hash_with_vm(&guard)
                    .map_err(|e| dwow_core::Error::Custom(format!("hash: {e}")))?
            };
            #[expect(clippy::unwrap_used, reason = "4-byte slice always converts to [u8; 4]")]
            let hash_u32 = u32::from_le_bytes(block_hash.as_bytes()[0..4].try_into().unwrap());
            if !target.hash_is_valid(hash_u32) {
                return Err(dwow_core::Error::Custom(format!(
                    "Block {} PoW invalid: hash={:#010x} target={:#010x}",
                    block.header.height, hash_u32, target
                )));
            }
        }
    }

    // 2.5 L2 transaction verification — for every non-coinbase tx, decode the
    // witness (L1 carried it; L1 barrier #1 keeps it out of the block hash),
    // reconcile it against the chain tx, and check proof presence.
    // Per mempool.md §1/§4, verified at both admission and block accept.
    // Failure here means a fabricated/unauthenticated tx — reject the block.
    // Coinbase is exempt (soundness = transparent WASM re-execution).
    // Full metadata-based VK + signature verification is done inside
    // execute_block, where the contract's metadata tables are available.
    for tx in &block.transactions {
        // P2-6: coinbase classification lives in dwow_chain::Transaction.
        // UNVERIFIED(P2-6): needs cargo test -p dwowd --lib -- daemon_sync_integration
        let is_coinbase = tx.is_pow_reward_coinbase_tx();
        if is_coinbase {
            continue;
        }
        // Genesis deployment txs are exempt — same soundness argument as the
        // coinbase exemption above: their authenticity is the pinned genesis
        // hash + merkle root, and their effect is transparent WASM
        // re-execution (__initialize) by apply_genesis_deployments.
        if block.header.height == BlockHeight::GENESIS
            && dwow_chain::execution::is_genesis_deployment_tx(tx)
        {
            continue;
        }
        if let Err(e) = dwow_chain::zk_verifier::verify_single_tx(tx) {
            match e {
                // Per mempool.md §1: the witness is load-bearing. A non-coinbase
                // transaction without a witness cannot be authenticated. Coinbase
                // is exempt (soundness = transparent WASM re-execution).
                dwow_chain::zk_verifier::VerifyError::NoWitness => {
                    return Err(dwow_core::Error::Custom(format!(
                        "Block {}: non-coinbase transaction missing witness — per mempool.md §1, witness is load-bearing",
                        block.header.height
                    )));
                }
                _ => return Err(dwow_core::Error::Custom(format!(
                    "Block {} L2 witness verification failed: {}", block.header.height, e
                ))),
            }
        }
    }

    // 2.6 Host-side reward check (Phase 3.4 compliance fix):
    // Verify coinbase reward meets emission schedule BEFORE expensive WASM execution.
    // Previously deferred entirely to WASM pow_reward_v1. Now enforced at host level
    // for fail-fast — reject under-reward blocks before spawning WASM runtime.
    {
        let expected = dwow_sdk::blockchain::expected_reward(block.header.height);
        // Spec: uncle_merkle.md §"Coinbase Split" — subtractive mass balance:
        // total_reward + Σ pin == expected_reward. Enforced here (fail-fast before
        // WASM execution) and again in connect_block via verify_uncle_split.
        // This single exact check subsumes the old lower/upper bound checks:
        // under-reward (total < effective) and over-reward (total > effective) are
        // both violations of the mass balance.
        // One implementation of Σ pin (`total_accepted_pin`) shared with the
        // connect-time split check and the block builder, so the three cannot
        // diverge — they previously summed with different filters and different
        // overflow behaviour.
        let total_pin = dwow_chain::total_accepted_pin(uncles)
            .map_err(|e| dwow_core::Error::Custom(format!(
                "Block {}: Σ pin: {e}", block.header.height
            )))?
            .get();
        let effective = expected.get().checked_sub(total_pin).ok_or_else(|| {
            dwow_core::Error::Custom(format!(
                "Block {}: Σ pin {} exceeds expected_reward({})",
                block.header.height, total_pin, expected
            ))
        })?;
        if block.header.total_reward.get() != effective {
            return Err(dwow_core::Error::Custom(format!(
                "Coinbase reward {} != expected_reward({}) - Σ pin({}) = {}",
                block.header.total_reward, block.header.height, total_pin, effective
            )));
        }

        // H3 — spendable-note mass balance (uncle_merkle.md §"Spendable-note mass
        // balance").
        //
        // NOTE: this used to say "the circuit constrains effective_value + total_pin
        // == value". That circuit was removed from the coinbase path in b6bf44f79
        // and nothing replaced the constraint, so the claim was false: the coinbase
        // note's committed value was unconstrained. It is now enforced here in
        // plaintext (the note's value is public), and by `pow_reward_v1`, which
        // re-derives the commitment from the plaintext preimage.
        let uncle_selector = dwow_native_token_contract::NativeTokenFunction::UncleMintV1 as u8;

        let pow_params = pow_reward_params(&block.transactions).ok_or_else(|| {
            dwow_core::Error::Custom("coinbase PoWRewardV1 params missing or malformed".to_string())
        })?;
        let coinbase_total_pin = pow_params.total_pin;

        if coinbase_total_pin != total_pin {
            return Err(dwow_core::Error::Custom(format!(
                "Coinbase total_pin {} != Σ pin {} (reward theft)",
                coinbase_total_pin, total_pin
            )));
        }

        // The coinbase's SPENDABLE value, bound to the emission schedule. Note the
        // two sides are independent quantities: `effective_value` comes from the
        // note's plaintext preimage (which `pow_reward_v1` re-derives into the
        // commitment), `total_pin` from the block's uncle set. Requiring their sum
        // to be exactly `expected_reward(H)` is the mass balance at NOTE level —
        // without it a producer could commit the note to the full base while also
        // paying uncle pins (total spendable = base + Σ pin) and still satisfy the
        // header check above.
        if pow_params.effective_value.checked_add(total_pin) != Some(expected.get()) {
            return Err(dwow_core::Error::Custom(format!(
                "Block {}: coinbase note value {} + Σ pin {} != expected_reward({}) \
                 (spendable-note over-mint)",
                block.header.height, pow_params.effective_value, total_pin, expected
            )));
        }

        // The coinbase note must be bound to the block's declared miner: the note
        // is spendable by whoever holds the secret behind the key its commitment
        // commits to, so an unbound key would let a producer mint a note spendable
        // by someone other than `header.miner`.
        //
        // GENESIS IS EXEMPT, for the same reason as the witness checks (2.5) —
        // and, until 2026-09-25, for the same reason as the block-size cap (0.5),
        // which no longer exists: genesis authenticity is the pinned genesis hash,
        // and genesis deliberately carries NO miner identity — `init_genesis` sets
        // `miner: [0u8; 32]` and genesis.md documents that as "No miner identity in
        // the header — the coinbase binds the mining key". Genesis runs through this
        // same acceptance path, so without the exemption every genesis block is
        // rejected. Every real block is still held to the binding.
        if block.header.height != BlockHeight::GENESIS
            && pow_params.commitment_attrs.public_key.to_bytes() != block.header.miner
        {
            return Err(dwow_core::Error::Custom(format!(
                "Block {}: coinbase note is bound to a key that is not header.miner",
                block.header.height
            )));
        }

        // Per-uncle note binding. Each minted uncle note must be bound to a key
        // that appears in THIS block's uncle set and carry exactly that uncle's
        // pin — otherwise the note is spendable by someone other than the uncle
        // miner, or pays the wrong amount. Order-independent: uncle-mint calls are
        // matched to uncles by (key, pin), not by position.
        let mut sum_uncle_value: u64 = 0;
        for tx in &block.transactions {
            for call in &tx.contract_calls {
                // Match on the CONTRACT as well as the byte. `data[0]` is a
                // native_token function selector only for calls to native_token;
                // for any other contract it is that contract's own function code.
                // Matching the byte alone decodes an unrelated call as
                // uncle-mint params and rejects the block — which is what
                // happened to every contract with a 0x07 function: attestation
                // (its former CheckNotRevokedV1 arm, removed 2026-10-22), identity (RevokeCapabilityV1),
                // darkbet_exchange (BuyPositionV1), game_room (ClosePotV1),
                // stablecoin (UpdateConfigV1).
                if call.contract_id != *dwow_sdk::crypto::NATIVE_TOKEN_CONTRACT_ID {
                    continue;
                }
                if call.data.first() != Some(&uncle_selector) {
                    continue;
                }
                let um = dwow_native_token_contract::model::UncleMintParamsV1::decode(call.data.get(1..).ok_or_else(|| dwow_core::Error::Custom("uncle mint call has no payload".into()))?)
                    .map_err(|e| dwow_core::Error::Custom(format!(
                        "Block {}: uncle mint params malformed: {e}", block.header.height
                    )))?;
                sum_uncle_value = sum_uncle_value.checked_add(um.input.value)
                    .ok_or_else(|| dwow_core::Error::Custom(
                        "Block: uncle note value sum overflow".to_string()
                    ))?;
                let note_key = um.commitment_attrs.public_key.to_bytes();
                let bound = uncles.iter().any(|u| {
                    u.pin_accepted
                        && u.pin_confirmed.get() == um.input.value
                        && u.header.miner == note_key
                });
                if !bound {
                    return Err(dwow_core::Error::Custom(format!(
                        "Block {}: uncle note (value {}, key {:?}) matches no included \
                         uncle's pin/key — reward theft",
                        block.header.height, um.input.value, note_key
                    )));
                }
            }
        }
        if sum_uncle_value != total_pin {
            return Err(dwow_core::Error::Custom(format!(
                "Uncle note values sum {} != Σ pin {} (over/under-mint)",
                sum_uncle_value, total_pin
            )));
        }
    }

    // 2.7 Fork detection BEFORE WASM execution (the single fork-selection decision
    // point): a next-height block that builds on a competing (uncle) parent is
    // either a heavier reorg (disconnect + connect the competing chain) or a
    // lighter uncle-chain extension (store as an uncle) — never executed against
    // the wrong cumulative-commit state.
    match chain_state
        .detect_reorg(block)
        .map_err(|e| dwow_core::Error::Custom(format!("detect_reorg failed: {}", e)))?
    {
        dwow_chain::ReorgSignal::Heavier { fork_height, competing_block } => {
            tracing::info!(target: "block_acceptor", "Reorg (pre-WASM): fork at height {}", fork_height);
            // Remove the competing parent so `detect_reorg` does not re-fire on it
            // when its extension is re-accepted (recursion guard).
            let parent_hash = chain_state
                .hash_block_with_cached_vm(&competing_block)
                .map_err(|e| dwow_core::Error::Custom(format!("Reorg: hash competing block: {}", e)))?;
            chain_state.remove_competing(fork_height, parent_hash);
            // Connect the competing parent (disconnect canonical block at
            // fork_height, connect the competing block on top of fork_height-1).
            activate_best_chain(
                chain_state,
                std::slice::from_ref(&competing_block),
                fork_height.pred().unwrap_or(BlockHeight::new(0)),
                fee_estimator,
                mempool,
            )?;
            // Re-accept the extension against the competing chain.
            return accept_block_locked(chain_state, block, uncles, vm, target, fee_estimator, mempool);
        }
        dwow_chain::ReorgSignal::Lighter => {
            // Store the uncle-chain extension BEFORE WASM and return
            // UncleExtended — executing it would fail pow_reward_v1 against the
            // wrong cumulative state.
            chain_state.store_competing_block(block, block.header.height)
                .map_err(|e| dwow_core::Error::Custom(format!("store competing block: {e}")))?;
            return Ok(dwow_chain::BlockConnectOutcome::UncleExtended);
        }
        dwow_chain::ReorgSignal::None => {}
    }

    // 2.5 Already-known guard — HASH-aware (sync-protocol.md §14.3). A block
    // BELOW the tip is a duplicate. A block AT the tip is a duplicate ONLY if
    // its hash matches the tip hash; a same-height block with a DIFFERENT hash
    // is a COMPETING block and MUST be stored for uncle rewards, not swallowed.
    let tip_height = chain_state.get_height();
    if block.header.height < tip_height {
        tracing::debug!(target: "block_acceptor",
            "Block {} below tip {} — duplicate, skipping", block.header.height, tip_height);
        return Ok(BlockConnectOutcome::AlreadyKnown);
    }
    if block.header.height == tip_height {
        let block_hash = chain_state.hash_block_with_cached_vm(block)
            .map_err(|e| dwow_core::Error::Custom(format!("hash block for dup check: {e}")))?;
        if chain_state.tip_hash().map(|(_, h)| h) == Some(block_hash) {
            tracing::debug!(target: "block_acceptor",
                "Block {} is the tip (duplicate) — skipping", block.header.height);
            return Ok(BlockConnectOutcome::AlreadyKnown);
        }
        // Competing block at the tip: store it via connect_block's
        // CompetingStored path (PoW/target/timestamp validation + dedup),
        // WITHOUT running WASM — pow_reward_v1 would fail against the already
        // advanced cumulative supply.
        tracing::debug!(target: "block_acceptor",
            "Block {} is a same-height competing block — storing", block.header.height);
        return chain_state.connect_block(block, uncles, None, None, None)
            .map_err(|e| dwow_core::Error::Custom(format!("store competing block: {e}")));
    }

    // 3. WASM execution — runs pow_reward_v1, persists cumulative supply chain
    // to the contracts sled tree via the overlay.
    tracing::debug!(target: "block_acceptor", "executing WASM ({} txs)...", block.transactions.len());
    let t0 = std::time::Instant::now();
    let outcome = match execute_block(chain_state, block, uncles, vm, block.header.height, target) {
        Ok(o) => o,
        Err(e) => {
            // Supply mismatches during bootstrap (heights 1-2) are expected
            // while TOTAL_SUPPLY is being seeded. Log with full context so
            // operators can distinguish transient sync issues from real bugs.
            let local_height = chain_state.get_height();
            tracing::warn!(
                target: "block_acceptor",
                "Block {} rejected at local height {}: {}",
                block.header.height, local_height, e
            );
            return Err(e);
        }
    };
    tracing::info!(target: "block_acceptor", "WASM execution complete ({:.1}s)", t0.elapsed().as_secs_f64());

    // Fee estimator sampling — every accepted block contributes its actual
    // gas usage to the rolling window (MOC close-out item 10.3). Previously
    // only the self-mining path called record_block; non-mining nodes never
    // sampled, reporting stale/MIN_FEE estimates permanently.
    // smol::block_on: accept_block is a sync fn in a sync call chain, but
    // record_block is async. Running the estimator update synchronously in
    // this path adds negligible latency (<1ms atomic pushes) to block accept.
    if let Some(estimator) = fee_estimator {
        smol::block_on(estimator.record_block(outcome.stats.gas_used));
    }

    // 4. Read cumulative supply state from the WASM execution overlay BEFORE
    // aggregation. This is the single bridge point between the contracts tree
    // (where WASM writes) and the supply_chain tree (where the host reads).
    // Reading from the overlay ensures we capture what the WASM just wrote,
    // without relying on a post-commit mirror.
    let (supply_chain_batch, sc_entry) = read_cumulative_from_overlay(
        chain_state, &outcome.overlay, block)?;

    // Defense-in-depth: every block MUST write cumulative supply state.
    // If WASM execution failed silently (empty overlay, deserialization
    // default), the chain would be bricked — subsequent blocks cannot
    // validate S_{H-1}. Fail hard so the operator can investigate.
    if supply_chain_batch.is_none() {
        return Err(dwow_core::Error::Custom(format!(
            "Block at height {} MUST write cumulative supply state; \
             WASM execution may have failed silently (empty overlay)",
            block.header.height
        )));
    }

    // Capture the contracts-tree undo BEFORE aggregation so `disconnect_block`
    // can reverse EVERY WASM contracts-tree write (not just the 3 cumulative
    // singletons). This is Bitcoin's `CBlockUndo`: the old value of every key
    // the WASM touched.
    let contracts_undo: Vec<(Vec<u8>, Option<Vec<u8>>)> = match outcome.overlay.diff(&[]) {
        Ok(diff) => {
            let mut ops = Vec::new();
            for (k, v) in diff.removed.iter() {
                ops.push((k.to_vec(), Some(v.to_vec())));
            }
            for (k, v) in diff.cache.iter() {
                match &v.0 {
                    Some(prev) => ops.push((k.to_vec(), Some(prev.to_vec()))),
                    None => ops.push((k.to_vec(), None)),
                }
            }
            ops
        }
        Err(e) => {
            return Err(dwow_core::Error::Custom(format!("contracts overlay diff: {e}")));
        }
    };
    let contracts_undo_bytes = dwow_serial::serialize(&contracts_undo);

    // 5. Aggregate WASM execution overlay into a sled batch.
    // Empty overlay is valid for blocks with no contract calls beyond coinbase.
    // The supply_chain_batch.is_none() guard above catches the critical case
    // where cumulative supply state was expected but not written.
    let contracts_batch = outcome.overlay.state.aggregate().unwrap_or_default();

    // Coinbase maturity (HAZOP C-6) is enforced inside chain_state.connect_block
    // — pre-sled-commit there, and the single copy (P2-1) also guards direct
    // connect_block callers that bypass this acceptor. No duplicate here.

    // 6. Atomic commit — blocks, contracts, supply_chain, consensus, commitment_set,
    // and nullifiers all committed in a single sled transaction.
    tracing::debug!(target: "block_acceptor", "committing to chain...");
    // H4: the contracts undo record is written ATOMICALLY with the block commit
    // (Bitcoin `CBlockUndo`) — passed into connect_block, which includes it in
    // the same cross-tree sled transaction. No separate post-commit write.
    let outcome = chain_state.connect_block(
        block, uncles, Some(contracts_batch), supply_chain_batch, Some(contracts_undo_bytes),
    ).map_err(|e| dwow_core::Error::Custom(format!("connect_block failed: {}", e)))?;
    tracing::debug!(target: "block_acceptor", "committed");

    // 7. Update in-memory cache AFTER the atomic transaction succeeds.
    if let Some(entry) = sc_entry {
        chain_state.supply_chain.update_cache(block.header.height, entry);
    }

    Ok(outcome)
}

/// Read cumulative supply state from the WASM execution overlay and build
/// a `CumulativeSupplyEntry` for the supply_chain tree.
///
/// The WASM `pow_reward_v1` writes cumulative state to the contracts tree
/// via the `SledTreeOverlay`. This function reads those values BEFORE
/// overlay aggregation, then uses `commit_to_batch()` to prepare an atomic
/// write to the supply_chain tree.
///
/// Returns:
/// - `Some(sled::Batch)` — the supply_chain batch to include in the atomic
///   transaction (None if no cumulative values were found — genesis or error)
/// - `Option<CumulativeSupplyEntry>` — the entry for post-commit cache update
fn read_cumulative_from_overlay(
    chain_state: &dwow_chain::CChainState,
    overlay: &sled_overlay::SledTreeOverlay,
    block: &Block,
) -> dwow_core::Result<(Option<sled::Batch>, Option<dwow_chain::CumulativeSupplyEntry>)> {
    let height = block.header.height;
    use dwow_native_token_contract::{
        NATIVE_TOKEN_CONTRACT_CUMULATIVE_BLIND,
        NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT,
        NATIVE_TOKEN_CONTRACT_INFO_TREE,
        NATIVE_TOKEN_CONTRACT_TOTAL_SUPPLY,
    };
    use dwow_sdk::crypto::NATIVE_TOKEN_CONTRACT_ID;
    use dwow_sdk::crypto::pasta_prelude::Group;

    let info_prefix = NATIVE_TOKEN_CONTRACT_ID.hash_state_id(NATIVE_TOKEN_CONTRACT_INFO_TREE);

    // Read TOTAL_SUPPLY from overlay — fail closed, never silently default to zero.
    // A missing or corrupt TOTAL_SUPPLY means WASM execution failed; substituting
    // zero would brick the cumulative supply chain for all subsequent blocks.
    let mut total_supply_key = Vec::from(info_prefix.as_slice());
    total_supply_key.extend_from_slice(NATIVE_TOKEN_CONTRACT_TOTAL_SUPPLY);
    let total_supply_raw = overlay
        .get(&total_supply_key)
        .map_err(|e| dwow_core::Error::Custom(format!("overlay read total_supply: {}", e)))?
        .ok_or_else(|| dwow_core::Error::Custom(
            "total_supply not found in WASM execution overlay".into()
        ))?;
    let total_supply: u64 = dwow_serial::deserialize(&total_supply_raw)
        .map_err(|e| dwow_core::Error::Custom(format!("deserialize total_supply: {}", e)))?;

    // Read CUMULATIVE_VALUE_COMMIT from overlay — fail closed.
    let mut cum_key = Vec::from(info_prefix.as_slice());
    cum_key.extend_from_slice(NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT);
    let value_commit_raw = overlay
        .get(&cum_key)
        .map_err(|e| dwow_core::Error::Custom(format!("overlay read value_commit: {}", e)))?
        .ok_or_else(|| dwow_core::Error::Custom(
            "cumulative_value_commit not found in WASM execution overlay".into()
        ))?;
    let value_commit: dwow_sdk::pasta::pallas::Point = dwow_serial::deserialize(&value_commit_raw)
        .map_err(|e| dwow_core::Error::Custom(format!("deserialize value_commit: {}", e)))?;

    // Read CUMULATIVE_BLIND from overlay — fail closed.
    let mut blind_key = Vec::from(info_prefix.as_slice());
    blind_key.extend_from_slice(NATIVE_TOKEN_CONTRACT_CUMULATIVE_BLIND);
    let blind_raw = overlay
        .get(&blind_key)
        .map_err(|e| dwow_core::Error::Custom(format!("overlay read blind: {}", e)))?
        .ok_or_else(|| dwow_core::Error::Custom(
            "cumulative_blind not found in WASM execution overlay".into()
        ))?;
    let blind: dwow_sdk::pasta::pallas::Scalar = dwow_serial::deserialize(&blind_raw)
        .map_err(|e| dwow_core::Error::Custom(format!("deserialize blind: {}", e)))?;

    // If no cumulative state was written (e.g., genesis block with no WASM),
    // return None — nothing to mirror.
    if total_supply == 0 && value_commit == dwow_sdk::pasta::pallas::Point::identity() {
        return Ok((None, None));
    }

    use dwow_chain::CumulativeSupplyEntry;
    let entry = CumulativeSupplyEntry {
        value_commit,
        blind,
        total_supply: SupplyAmount::new(total_supply),
    };

    // M10: host-side re-derivation — do NOT trust the WASM overlay mirror
    // blindly. Recompute S_H = S_{H-1} + C_base from the coinbase's value
    // commitment and the previous supply entry, then cross-check against what
    // WASM wrote. A divergence means the WASM overlay and the host disagree on
    // supply accounting — reject the block.
    if let Some(coinbase_params) = block.transactions.first()
        .and_then(|tx| tx.contract_calls.first())
        .filter(|c| c.data.first() == Some(&(dwow_native_token_contract::NativeTokenFunction::PoWRewardV1 as u8)))
        .and_then(|c| dwow_native_token_contract::model::PoWRewardParamsV1::decode(c.data.get(1..).unwrap_or(&[])).ok())
    {
        let prev = chain_state.supply_chain
            .get(height.pred().unwrap_or(BlockHeight::new(0)))
            .map_err(|e| dwow_core::Error::Custom(format!("supply_chain get prev: {e}")))?;
        // P2-2: the S_H = S_{H-1} + C_H formula is now computed ONLY by the
        // shared CumulativeSupplyChain::compute_next helper (the same helper
        // build_linear_coinbase_effective uses for the circuit cross-check)
        // instead of being re-inlined here.
        // UNVERIFIED(P2-2): needs cargo test -p dwowd --lib -- daemon_sync_integration
        let expected = dwow_chain::CumulativeSupplyChain::compute_next(
            &prev,
            coinbase_params.output.value_commit,
            coinbase_params.input.value_blind.inner(),
            SupplyAmount::new(coinbase_params.input.value),
        );
        if expected.value_commit != entry.value_commit
            || expected.blind != entry.blind
            || expected.total_supply.get() != entry.total_supply.get()
        {
            return Err(dwow_core::Error::Custom(format!(
                "cumulative supply re-derivation mismatch: host (commit={:?}, blind={:?}, supply={}) != overlay (commit={:?}, blind={:?}, supply={})",
                expected.value_commit, expected.blind, expected.total_supply.get(),
                entry.value_commit, entry.blind, entry.total_supply.get()
            )));
        }
    }

    // Build the supply_chain batch for atomic commit
    let mut batch = sled::Batch::default();
    chain_state.supply_chain.commit_to_batch(&mut batch, height, &entry)
        .map_err(|e| dwow_core::Error::Custom(format!("supply_chain commit_to_batch: {}", e)))?;

    Ok((Some(batch), Some(entry)))
}

/// Roll back the native-token cumulative-commit singletons (TOTAL_SUPPLY,
/// CUMULATIVE_VALUE_COMMIT, CUMULATIVE_BLIND) in the contracts tree to the
/// value recorded at `height` in the supply_chain tree (i.e. `S_{height}`).
///
/// `disconnect_block` deliberately does NOT touch the contracts tree — it relies
/// on re-execution to overwrite the singletons. A reorg must therefore restore
/// the singletons to the shared-prefix value BEFORE re-connecting the competing
/// chain, otherwise the competing block's `pow_reward_v1` reads the stale
/// `S_{tip}` and fails the `old_cumulative_commit` check.
fn rollback_cumulative_commit(chain_state: &CChainState, height: BlockHeight) -> Result<()> {
    use dwow_native_token_contract::{
        NATIVE_TOKEN_CONTRACT_CUMULATIVE_BLIND,
        NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT,
        NATIVE_TOKEN_CONTRACT_INFO_TREE,
        NATIVE_TOKEN_CONTRACT_TOTAL_SUPPLY,
    };
    use dwow_sdk::crypto::NATIVE_TOKEN_CONTRACT_ID;

    let prev_entry = chain_state
        .supply_chain
        .get(height)
        .map_err(|e| dwow_core::Error::Custom(format!("Reorg: supply_chain get({}): {}", height, e)))?;
    let info_prefix = NATIVE_TOKEN_CONTRACT_ID.hash_state_id(NATIVE_TOKEN_CONTRACT_INFO_TREE);
    let mut rollback = sled::Batch::default();

    let mut total_key = Vec::from(info_prefix.as_slice());
    total_key.extend_from_slice(NATIVE_TOKEN_CONTRACT_TOTAL_SUPPLY);
    rollback.insert(total_key, dwow_serial::serialize(&prev_entry.total_supply.get()));

    let mut cum_key = Vec::from(info_prefix.as_slice());
    cum_key.extend_from_slice(NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT);
    rollback.insert(cum_key, dwow_serial::serialize(&prev_entry.value_commit));

    let mut blind_key = Vec::from(info_prefix.as_slice());
    blind_key.extend_from_slice(NATIVE_TOKEN_CONTRACT_CUMULATIVE_BLIND);
    rollback.insert(blind_key, dwow_serial::serialize(&prev_entry.blind));

    chain_state
        .store
        .contracts
        .apply_batch(rollback)
        .map_err(|e| dwow_core::Error::Custom(format!("Reorg: contracts rollback: {}", e)))
}

/// Adopt a competing chain that carries more accumulated work than the local
/// canonical chain (Bitcoin `DisconnectBlock`/`ConnectBlock`, the single reorg
/// path). `competing_blocks` are the competing blocks in ascending height order,
/// from `fork_point + 1` up to the extension's parent; the caller re-accepts the
/// extension block after this returns.
///
/// Spec: consensus.md §Fork Choice Rule (heaviest-chain); sync-protocol.md §19.
///
/// `mempool` — when the caller has one — receives the displaced blocks' transactions back once the
/// reconnect has succeeded (`OBL-C44`). A reorg removes canonical blocks from the chain but does not
/// remove their transactions from the world: they were valid, they are now unconfirmed, and a node that
/// simply drops them has silently discarded the fee-paying work it had already accepted. `None` where no
/// handle exists (genesis) or where the caller has none to give (the test harnesses).
pub fn activate_best_chain(
    chain_state: &CChainState,
    competing_blocks: &[Block],
    fork_point: BlockHeight,
    fee_estimator: Option<&std::sync::Arc<dwow_chain::fee_estimator::FeeEstimator>>,
    mempool: Option<&dwow_mempool::MempoolPtr>,
) -> Result<()> {
    // Serialize the whole reorg (disconnect + reconnect) against other reorgs
    // and against the miner's block application, so the broadcast-path and
    // sync-path reorgs cannot interleave on the nullifier/commitment sets.
    let _reorg = chain_state.lock_reorg();

    // 0. Finality veto: a reorg that would disconnect a block carrying a
    //    verified anchor proof is refused before any state is touched. The
    //    depth-1 path checks the canonical tip in `detect_reorg`; this shared
    //    boundary also covers the general sync-path reorg, which had no such
    //    check and would have disconnected a finalized ancestor (`safety.md`
    //    §13).
    let displaced_is_finalized = chain_state
        .displaced_range_is_finalized(fork_point)
        .map_err(|e| dwow_core::Error::Custom(format!("reorg finality check: {e}")))?;
    if displaced_is_finalized {
        return Err(dwow_core::Error::Custom(format!(
            "Reorg refused: disconnecting heights {}..={} would orphan a finalized block",
            fork_point.succ(),
            chain_state.get_height(),
        )));
    }

    // 0.1. Future-timestamp policy over the entire competing fork before any
    //      state is touched. The sync-path reorg (`reorg_to_heavier_chain`)
    //      fetches these blocks directly from a peer, bypassing the relay and
    //      pull-sync pre-filters; without this a future-dated ancestor enters the
    //      consensus timestamp and median windows. Refusing before
    //      `rollback_cumulative_commit` also avoids a disconnect-then-restore
    //      cycle for a peer-supplied bad fork.
    for competing in competing_blocks {
        check_block_future_timestamp(competing)?;
    }

    // 1. Restore the cumulative-commit singletons to S_{fork_point} (the shared prefix).
    rollback_cumulative_commit(chain_state, fork_point)?;

    // 2. Disconnect canonical blocks from the tip down to fork_point + 1,
    //    stashing each removed block so a failed reconnect is diagnosable.
    let mut disconnected: Vec<Block> = Vec::new();
    let mut h = chain_state.get_height();
    while h > fork_point {
        let block = chain_state.get_block(h).map_err(|e| {
            dwow_core::Error::Custom(format!("Reorg: get_block({}) before disconnect: {}", h, e))
        })?;
        if let Err(e) = chain_state.disconnect_block(h) {
            log_reorg_failure(
                chain_state,
                fork_point,
                &disconnected,
                &format!("disconnect_block({h}) failed: {e}"),
            );
            return Err(reorg_failure_after_restore(
                chain_state,
                &disconnected,
                fork_point,
                fee_estimator,
                format!("disconnect_block({h}) failed: {e}"),
            ));
        }
        disconnected.push(block);
        h = h.pred().unwrap_or(BlockHeight::new(0));
    }

    // 3. Connect the competing chain fork_point+1 ..= N in order (full pipeline:
    //    PoW, WASM re-execution against the restored cumulative state, commit).
    let flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
    for competing in competing_blocks {
        let rx_cache = match chain_state.get_cache(competing.header.randomx_key) {
            Ok(c) => c,
            Err(e) => {
                log_reorg_failure(chain_state, fork_point, &disconnected, &format!("RandomX cache: {e}"));
                return Err(reorg_failure_after_restore(
                    chain_state, &disconnected, fork_point, fee_estimator,
                    format!("RandomX cache: {e}"),
                ));
            }
        };
        let vm = match randomx::RandomXVM::new(flags, Some(rx_cache), None) {
            Ok(v) => Arc::new(std::sync::Mutex::new(v)),
            Err(e) => {
                log_reorg_failure(chain_state, fork_point, &disconnected, &format!("RandomX VM: {e}"));
                return Err(reorg_failure_after_restore(
                    chain_state, &disconnected, fork_point, fee_estimator,
                    format!("competing block RandomX VM: {e}"),
                ));
            }
        };
        let target = competing.header.target;
        let outcome = match accept_block_locked(chain_state, competing, &[], &vm, target, fee_estimator, mempool) {
            Ok(o) => o,
            Err(e) => {
                log_reorg_failure(chain_state, fork_point, &disconnected, &format!("accept_block: {e}"));
                return Err(reorg_failure_after_restore(
                    chain_state, &disconnected, fork_point, fee_estimator,
                    format!("accept_block: {e}"),
                ));
            }
        };
        if !matches!(outcome, BlockConnectOutcome::CanonicalExtension { .. }) {
            log_reorg_failure(
                chain_state,
                fork_point,
                &disconnected,
                &format!("non-canonical outcome {outcome:?}"),
            );
            return Err(reorg_failure_after_restore(
                chain_state, &disconnected, fork_point, fee_estimator,
                format!(
                    "competing block at {} not accepted as canonical (got {:?})",
                    competing.header.height, outcome
                ),
            ));
        }
    }

    // 4. Return the displaced blocks' transactions to the mempool (`OBL-C44`).
    //
    // The disconnected blocks are already collected above — stashed so a failed reconnect could be
    // diagnosed — so this is where they stop being merely diagnostic. Their transactions were accepted
    // once and are unconfirmed now; dropping them discards work the node had already validated, and on a
    // deep reorg it discards a whole fork's worth of it.
    //
    // Two exclusions, and they are the same exclusion the mining paths make for the same reason: the
    // **coinbase** and the **fee collection** are generated by the block that carried them — the coinbase
    // pays that block's reward, and FeeCollectV1 claims that block's fee pot and closes its commitment
    // merkle tree — so neither is a transaction the mempool can admit twice. Everything else goes back,
    // and the mempool's own admission rules decide whether it is worth keeping.
    //
    // Ordered AFTER the reconnect: the mempool is not touched until the reorg has actually happened, so a
    // failed reorg (every failure path above returns, with `log_reorg_failure`) leaves no trace of having
    // been attempted. The rules are admission-time and this is a local policy, so the mempool's own
    // `add` — which is async — is driven the way the fee estimator is a few lines below the caller.
    if let Some(mempool) = mempool {
        let mut readmitted = 0usize;
        for block in &disconnected {
            for tx in &block.transactions {
                if tx.is_pow_reward_coinbase_tx() || tx.is_fee_collect_tx() {
                    continue;
                }
                // A tx the mempool refuses (already spent, too large, now-invalid fee) is not an error
                // here: admission is the mempool's decision and this path is returning opportunities,
                // not asserting them.
                let _ = smol::block_on(mempool.add(tx.clone()));
                readmitted += 1;
            }
        }
        if readmitted > 0 {
            tracing::info!(target: "block_acceptor",
                "Reorg: returned {} transaction(s) from {} disconnected block(s) to the mempool",
                readmitted, disconnected.len());
        }
    }
    Ok(())
}

/// Log a failed reorg so operators can see the chain is truncated and needs re-sync.
fn log_reorg_failure(
    chain_state: &CChainState,
    fork_point: BlockHeight,
    disconnected: &[Block],
    cause: &str,
) {
    tracing::error!(
        target: "block_acceptor",
        "Reorg failed ({cause}) — chain truncated at height {}; {} disconnected block(s) need re-sync",
        fork_point,
        disconnected.len()
    );
    for b in disconnected {
        match chain_state.hash_block_with_cached_vm(b) {
            Ok(bh) => tracing::info!(target: "block_acceptor", "  disconnected block {}: {bh}", b.header.height),
            Err(_) => tracing::info!(target: "block_acceptor", "  disconnected block {}", b.header.height),
        }
    }
}

/// Re-apply the canonical blocks a failed reorg disconnected, in ascending
/// height order, so a failed [`activate_best_chain`] does not leave the chain
/// truncated. This is the rollback half of the reorg: `activate_best_chain`
/// disconnects before it knows the competing chain will connect, and a peer
/// can supply a chain that is heavier by accumulated work but fails full
/// validation on connect (`safety.md` §13).
///
/// No mempool is passed: the displaced transactions are returned only after a
/// *successful* reorg, so a restore must not touch the mempool.
fn restore_disconnected_chain(
    chain_state: &CChainState,
    disconnected: &[Block],
    fee_estimator: Option<&std::sync::Arc<dwow_chain::fee_estimator::FeeEstimator>>,
) -> Result<()> {
    let flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
    for block in disconnected.iter().rev() {
        let rx_cache = chain_state.get_cache(block.header.randomx_key).map_err(|e| {
            dwow_core::Error::Custom(format!(
                "restore RandomX cache at height {}: {e}",
                block.header.height
            ))
        })?;
        let vm = randomx::RandomXVM::new(flags, Some(rx_cache), None).map_err(|e| {
            dwow_core::Error::Custom(format!(
                "restore RandomX VM at height {}: {e}",
                block.header.height
            ))
        })?;
        let vm = Arc::new(std::sync::Mutex::new(vm));
        let outcome = accept_block_locked(
            chain_state,
            block,
            &[],
            &vm,
            block.header.target,
            fee_estimator,
            None,
        )?;
        if !matches!(outcome, BlockConnectOutcome::CanonicalExtension { .. }) {
            return Err(dwow_core::Error::Custom(format!(
                "restore: canonical block at height {} reconnected as {outcome:?}",
                block.header.height
            )));
        }
    }
    Ok(())
}

/// Turn a reorg failure into the error the caller sees after attempting to put
/// the disconnected canonical chain back. If the restore also fails, the error
/// says so explicitly — a silent truncation is worse than a loud one.
fn reorg_failure_after_restore(
    chain_state: &CChainState,
    disconnected: &[Block],
    fork_point: BlockHeight,
    fee_estimator: Option<&std::sync::Arc<dwow_chain::fee_estimator::FeeEstimator>>,
    cause: String,
) -> dwow_core::Error {
    match restore_disconnected_chain(chain_state, disconnected, fee_estimator) {
        Ok(()) => dwow_core::Error::Custom(format!(
            "Reorg failed ({cause}); canonical chain restored, {} block(s) reconnected",
            disconnected.len()
        )),
        Err(restore) => dwow_core::Error::Custom(format!(
            "Reorg failed ({cause}) AND rollback failed ({restore}) — chain truncated at height {fork_point}"
        )),
    }
}

