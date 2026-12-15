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

//! Linear-testnet consensus initialization task
//!
//! Spec: sync-protocol.md §1 (SyncClient + BlockSink), §13 (async production logic).
//!
//! This module handles P2P block sync for the linear blockchain.
//! On startup, it queries connected peers for their best height via
//! GetTip/Tip, then pulls missing blocks via GetBlocks/Blocks and
//! applies them through full validation.

use std::sync::{atomic::Ordering, Arc};

use dwow_core::barb::{BarbId, ExhibitsBarb};
use smol::Executor;
use tracing::{debug, error, info, warn};

use dwow_chain::sync_boundary::{apply_genesis_filter, GenesisFilterMode};
use dwow_chain::sync_connection::sync_batch_len;
use crate::proto::linear_sync_client::{LinearSyncClient, PeerTip};
use crate::{DwowNodePtr, Result, SyncState};

use crate::block_acceptor::{accept_block_with_mempool, activate_best_chain};
use dwow_sdk::blockchain::BlockHeight;

/// Proof of genesis authority possession — replaces bare `bool`.
///
/// A zero-sized marker type: `new()` is infallible, so `Some(GenesisAuthority)`
/// carries the CREATE_GENESIS authorization at the type level rather than
/// through any key-material check. Key possession itself is enforced at the
/// consensus level — peers reject blocks whose genesis hash does not match
/// the compile-time constant (see `GenesisAuthority::new`).
///
/// Per type-system.md §5.1: "A bare `bool` SHALL NOT gate consensus-critical
/// paths. Consensus authority SHALL be represented by nominal marker types
/// constructible only through proof of capability possession."
#[derive(Clone)]
pub struct GenesisAuthority {
    _private: (),
}

impl GenesisAuthority {
    /// Construct a genesis authority marker. The `create_genesis` flag
    /// must already be verified in `main.rs` — this constructor is the
    /// type-level witness that replaces the bare `bool`.
    ///
    /// Defense-in-depth (HAZOP F7): genesis hash verification already
    /// prevents non-genesis miners from producing valid blocks — peers
    /// reject blocks whose genesis hash doesn't match the compile-time
    /// constant (lib.rs genesis_hash.txt check). A wrong-key node
    /// produces an invalid genesis block rejected by all peers.
    /// Key binding is enforced at the consensus level, not the type level.
    pub fn new() -> Self {
        Self { _private: () }
    }

}

impl dwow_core::barb::ExhibitsBarb for GenesisAuthority {
    fn exhibited_barbs() -> &'static [dwow_core::barb::BarbId] {
        // Genesis authority exhibits ↓mine — only this process may create
        // genesis and mine without peers. Per type-system.md §5.1, the
        // compiler witnesses the mining barb at compile time.
        &[dwow_core::barb::BarbId::Mine]
    }
}

/// Auxiliary structure representing node consensus init task configuration.
#[derive(Clone)]
pub struct ConsensusInitTaskConfig {
    /// Skip syncing process and start node right away
    pub skip_sync: bool,
    /// Proof of genesis authority. Only the genesis authority may mine
    /// without peers. `None` means this node is not a genesis authority.
    pub genesis_authority: Option<GenesisAuthority>,
}

impl ExhibitsBarb for ConsensusInitTaskConfig {
    fn exhibited_barbs() -> &'static [BarbId] {
        // Consensus init gates sync protocol and mining authorization.
        // Per type-system.md §10.4: the config carries {↓verify} (sync
        // validation), {↓sync-barrier} (catch-up gate), {↓gossip-forward}
        // (tip/block relay), and {↓mine} (when genesis_authority is Some —
        // the Mine barb is declared at the type level, enforced at runtime
        // by GenesisAuthority's own ExhibitsBarb impl).
        &[
            BarbId::Verify,
            BarbId::SyncBarrier,
            BarbId::GossipForward,
            BarbId::Mine,
        ]
    }
}

/// Outcome of a reorg attempt against a peer's competing chain.
pub(crate) enum ReorgOutcome {
    /// The competing chain carried more work and was adopted — the caller
    /// re-accepts the extension block.
    Applied,
    /// The competing chain was not heavier — keep the local canonical chain.
    NotHeavier,
    /// The reorg attempt failed (fetch/validation error).
    Failed,
}

/// Maximum number of blocks a reorg may displace (Bitcoin Core `-maxreorg`).
/// A competing chain diverging further back than this is rejected, not walked.
const MAX_REORG_DEPTH: u64 = 100;

/// Sync-path reorg (Bitcoin `ActivateBestChain`): when a synced block fails to
/// apply because it builds on a parent we do not hold (the `old_cumulative_commit`
/// mismatch), fetch the competing chain from the peer, find the common ancestor,
/// and — if the competing chain carries more accumulated work — disconnect our
/// blocks down to the ancestor and connect the competing chain.
///
/// Spec: consensus.md §Fork Choice Rule (heaviest-chain); sync-protocol.md §19.
pub(crate) async fn reorg_to_heavier_chain(
    blockchain: &Arc<dwow_chain::CChainState>,
    block: &dwow_chain::Block,
    peer: &mut dwow_chain::sync_connection::SyncPeer,
    mempool: Option<&dwow_mempool::MempoolPtr>,
) -> ReorgOutcome {
    let local_height = blockchain.get_height();
    // Only a next-height block can extend a competing chain.
    if block.header.height != local_height.succ() {
        return ReorgOutcome::NotHeavier;
    }

    // 1. Walk back from the block's parent to the common ancestor, collecting
    //    the competing blocks (fork_point+1 ..= block.height-1). The walk is
    //    bounded by MAX_REORG_DEPTH and validates each fetched block's PoW so a
    //    peer cannot inflate chain work with unmined hard targets (C1).
    let mut competing: Vec<dwow_chain::Block> = Vec::new();
    let mut cursor = block.header.height.pred().unwrap_or(BlockHeight::new(1));
    let mut fork_point = BlockHeight::new(0);
    let mut walked: u64 = 0;

    loop {
        walked += 1;
        if walked > MAX_REORG_DEPTH {
            warn!(target: "dwowd::task::consensus_linear_init_task",
                "Reorg: fork walk exceeded MAX_REORG_DEPTH ({}) — rejecting", MAX_REORG_DEPTH);
            return ReorgOutcome::Failed;
        }
        let local_block = match blockchain.get_block(cursor) {
            Ok(b) => b,
            Err(e) => {
                warn!(target: "dwowd::task::consensus_linear_init_task",
                    "Reorg: local get_block({cursor}) failed: {e} — aborting fork walk (local chain gap)");
                return ReorgOutcome::Failed;
            }
        };
        let fetched = match peer.request_blocks(cursor, 1).await {
            Ok(bs) if !bs.is_empty() => bs[0].clone(),
            _ => return ReorgOutcome::Failed,
        };
        let local_hash = match blockchain.get_vm(local_block.header.randomx_key) {
            Ok(vm) => {
                let guard = vm.lock().unwrap_or_else(|e| e.into_inner());
                match local_block.hash_with_vm(&*guard) {
                    Ok(h) => h,
                    Err(_) => return ReorgOutcome::Failed,
                }
            }
            Err(_) => return ReorgOutcome::Failed,
        };
        let fetched_hash = match blockchain.get_vm(fetched.header.randomx_key) {
            Ok(vm) => {
                let guard = vm.lock().unwrap_or_else(|e| e.into_inner());
                match fetched.hash_with_vm(&*guard) {
                    Ok(h) => h,
                    Err(_) => return ReorgOutcome::Failed,
                }
            }
            Err(_) => return ReorgOutcome::Failed,
        };
        // PoW-anchored work (C1): the fetched block must satisfy its own
        // declared target, else a peer could claim a hard (low) target without
        // mining it and inflate chain work to force a reorg.
        let fetched_hash_u32 = {
            let b = fetched_hash.as_bytes();
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        };
        if !fetched.header.target.hash_is_valid(fetched_hash_u32) {
            warn!(target: "dwowd::task::consensus_linear_init_task",
                "Reorg: fetched block at height {} failed PoW — rejecting", fetched.header.height);
            return ReorgOutcome::Failed;
        }
        if local_hash == fetched_hash {
            fork_point = cursor;
            break;
        }
        competing.insert(0, fetched);
        if cursor <= BlockHeight::GENESIS {
            break;
        }
        cursor = cursor.pred().unwrap_or(BlockHeight::new(0));
    }

    if fork_point.is_zero() {
        warn!(target: "dwowd::task::consensus_linear_init_task",
            "Reorg: no common ancestor found for block at height {}", block.header.height);
        return ReorgOutcome::Failed;
    }

    // Validate the fetched competing chain is height-contiguous BEFORE any
    // disconnect — a malformed/lying peer must not cause us to delete valid
    // canonical blocks (validate first, then disconnect).
    let expected_len = local_height.get().saturating_sub(fork_point.get());
    if competing.len() as u64 != expected_len {
        warn!(target: "dwowd::task::consensus_linear_init_task",
            "Reorg: competing chain length {} != expected {} (fork at {}) — rejecting",
            competing.len(), expected_len, fork_point.get());
        return ReorgOutcome::Failed;
    }
    for (i, b) in competing.iter().enumerate() {
        let expected_h = fork_point.get() + 1 + i as u64;
        if b.header.height.get() != expected_h {
            warn!(target: "dwowd::task::consensus_linear_init_task",
                "Reorg: competing block {} at height {} != expected {} — rejecting",
                i, b.header.height.get(), expected_h);
            return ReorgOutcome::Failed;
        }
    }

    // 2. Heaviest-chain comparison (consensus.md §Fork Choice Rule): the
    //    competing chain (fork_point+1 ..= block.height) vs our displaced
    //    canonical blocks (fork_point+1 ..= local_height).
    //
    // P2-9 cross-ref: this walk-and-sum is the general-depth form of the
    // heaviest-chain comparison. CChainState::detect_reorg
    // (src/linear/src/chain_state.rs) uses the algebraic
    // fork_point == current_height - 1 specialization
    // (accumulated_work - work(canonical_tip) + work(uncle_parent) +
    // work(block)) — exact there because a next-height block whose parent is
    // the competing block at current_height displaces exactly one canonical
    // block. This version handles fork points up to MAX_REORG_DEPTH back;
    // both use the same strict-greater comparison.
    let mut displaced_work: u128 = 0;
    let mut h = fork_point.succ();
    while h <= local_height {
        match blockchain.get_block(h) {
            Ok(b) => {
                displaced_work = displaced_work.saturating_add(b.header.target.chain_work());
            }
            Err(e) => {
                warn!(target: "dwowd::task::consensus_linear_init_task",
                    "Reorg: local get_block({h}) failed while summing displaced_work: {e} — aborting");
                return ReorgOutcome::Failed;
            }
        }
        h = h.succ();
    }
    let mut competing_work: u128 = 0;
    for b in &competing {
        competing_work = competing_work.saturating_add(b.header.target.chain_work());
    }
    competing_work = competing_work.saturating_add(block.header.target.chain_work());
    if competing_work <= displaced_work {
        debug!(target: "dwowd::task::consensus_linear_init_task",
            "Reorg: competing chain not heavier (competing_work={} <= displaced_work={})",
            competing_work, displaced_work);
        return ReorgOutcome::NotHeavier;
    }

    // 3. Reorg: roll back cumulative commit, disconnect, connect competing chain.
    // The reorg returns the displaced blocks' transactions to the mempool (`OBL-C44`) — this is the
    // site the row names: the decision was made here, and the handle is threaded in from the caller
    // rather than being out of reach.
    //
    // The apply lock is taken HERE, not across the network walk above: the walk
    // is read-only and awaits a peer, and a std::sync guard cannot cross an
    // await in a Send future. The mutation it protects is this synchronous
    // reconnect sequence (OBL-C269).
    let _apply = blockchain.lock_apply();
    if let Err(e) = activate_best_chain(blockchain, &competing, fork_point, None, mempool) {
        error!(target: "dwowd::task::consensus_linear_init_task",
            "Reorg failed at height {}: {}", block.header.height, e);
        return ReorgOutcome::Failed;
    }

    info!(target: "dwowd::task::consensus_linear_init_task",
        "Reorg applied: disconnected {} block(s), connected {} competing block(s) (fork at {})",
        local_height.get().saturating_sub(fork_point.get()), competing.len(), fork_point.get());
    ReorgOutcome::Applied
}

/// OBL-C34: the **adopt** path's genesis admission, as a seam the tests can drive.
///
/// The genesis a peer hands us *is* the chain's identity, so it is checked against the compiled-in
/// pin before anything is adopted from it. The four magic bytes the loop checks are a network
/// label, not a trust anchor: a peer that knows the magic can present any genesis it likes.
///
/// This decision lived inline in the pull loop, where nothing could reach it — the loop needs a
/// live peer, a RandomX cache and a synced head, so the register recorded the refusal as
/// *unmeasured* and said so rather than claiming a closure. Extracting it costs one function and
/// makes the negative measurable:
/// `tests::genesis::the_adopt_path_refuses_a_second_genesis` builds a second genesis from a
/// different key, hashes it, and drives this function with it.
///
/// The height guard is here rather than at the call site so the rule reads as a rule — only the
/// genesis is the chain's identity — and so a test can assert the other direction too: a block at
/// any other height is admitted by this function whatever its hash carries.
pub(crate) fn admit_received_genesis(block: &dwow_chain::Block, hash: &blake3::Hash) -> Result<()> {
    if block.header.height != BlockHeight::GENESIS {
        return Ok(());
    }
    crate::check_genesis_pin(hash.as_bytes(), "received")
}

/// Async task to initialize consensus for darkwow-devnet mode.
///
/// A single pull loop matching the wallet (`bin/dww/src/sync_task.rs`): dial
/// full-node peers on the sync rail, take the max peer tip, then pull missing
/// blocks by height and accept each through the full validation path. Caught-up
/// is a LOCAL property (`local_height >= max_peer_height`); mining is a separate
/// gate (`caught_up AND (authority OR has_peers)`). Fork selection (heaviest
/// chain + reorg) is handled inside `accept_block` / `activate_best_chain`.
pub async fn consensus_linear_init_task(
    node: DwowNodePtr,
    config: ConsensusInitTaskConfig,
    _ex: Arc<Executor<'static>>,
) -> Result<()> {
    info!(target: "dwowd::task::consensus_linear_init_task", "Starting linear consensus init...");

    if config.skip_sync {
        node.mining_state.sync_state.store(SyncState::CaughtUp as u8, Ordering::SeqCst);
        return std::future::pending().await;
    }

    let blockchain = match &node.chain_state {
        Some(lb) => lb.clone(),
        None => {
            node.mining_state.sync_state.store(SyncState::CaughtUp as u8, Ordering::SeqCst);
            return std::future::pending().await;
        }
    };

    let p2p = node.p2p_handler.p2p.clone();
    let client = LinearSyncClient::new(&p2p);
    let authority = config.genesis_authority.is_some();

    loop {
        smol::Timer::after(std::time::Duration::from_secs(30)).await;

        let local_height = blockchain.get_height();
        let magic = node.p2p_handler.p2p.settings().read().await.magic_bytes.0;
        let our_genesis_hash = if local_height >= BlockHeight::GENESIS {
            blockchain.genesis_hash().map(dwow_chain::sync_types::BlockHash::from_hash)
        } else {
            None
        };

        // Dial full-node peers over the unified sync rail (port+2).
        let mut sync_peers = client.dial_sync_peers(magic, our_genesis_hash.clone()).await;

        // Collect tips, keeping each one with the peer that answered it, so the genesis filter below can
        // decide which peers this node may pull from (`OBL-C29`).
        let mut answered: Vec<(usize, PeerTip)> = Vec::new();
        for (index, peer) in sync_peers.iter_mut().enumerate() {
            if let Ok(tip) = peer.request_tip().await {
                if let Ok(pt) = PeerTip::from_tip(&tip) {
                    answered.push((index, pt));
                }
            }
        }

        // Genesis compatibility over the peer *set*: Path A compares each peer's genesis with ours, and
        // Path B — for a node that holds no genesis yet — votes on which genesis the peers present, with
        // the model's tie-breaker. This is the multi-peer decision the per-connection handshake could not
        // make, which is where the code had deferred it; the peer set is visible here.
        //
        // `Strict`: a peer whose chain this node cannot validate is not a sync source, and chasing its
        // height would only walk a chain `accept_block` refuses. `Relaxed` is for a node that must never
        // let the filter block sync, and `Off` for tests; see `GenesisFilterMode`.
        const GENESIS_FILTER: GenesisFilterMode = GenesisFilterMode::Strict;
        let tip_values: Vec<PeerTip> = answered.iter().map(|(_, tip)| tip.clone()).collect();
        let compatible = apply_genesis_filter(our_genesis_hash.clone(), &tip_values, GENESIS_FILTER);
        let kept_tips: Vec<PeerTip> = compatible.iter().map(|i| tip_values[*i].clone()).collect();
        if kept_tips.len() != sync_peers.len() {
            info!(target: "dwowd::task::consensus_linear_init_task",
                "Genesis filter ({:?}): {}/{} dialed peer(s) are compatible with this node's chain",
                GENESIS_FILTER, kept_tips.len(), sync_peers.len());
        }

        // max_peer_height is the height of a chain this node can actually validate, so it is taken over
        // the compatible tips only.
        let mut max_peer_height = BlockHeight::new(0);
        for tip in &kept_tips {
            if tip.height > max_peer_height {
                max_peer_height = tip.height;
            }
        }

        // Drop the **rejected** peers — which closes their connections — so the pull loop cannot use them.
        // A peer that never answered a tip request keeps its place: the filter judges the tips it was
        // given, and a silent peer is the spec's "simply skipped" case rather than one this rule may
        // exclude. So what is dropped is the peers whose tip the filter refused, not "everything not kept".
        let rejected: std::collections::HashSet<usize> = answered
            .iter()
            .enumerate()
            .filter_map(|(slot, (index, _))| (!compatible.contains(&slot)).then_some(*index))
            .collect();
        if !rejected.is_empty() {
            sync_peers = sync_peers
                .into_iter()
                .enumerate()
                .filter_map(|(index, peer)| (!rejected.contains(&index)).then_some(peer))
                .collect();
        }

        // Pull missing blocks by height (Monero pull sync).
        let mut next_height = local_height.succ();
        while next_height <= max_peer_height {
            // P2-4: shared batch-window arithmetic. The loop guard above
            // makes the subtraction exact; sync_batch_len saturates
            // defensively for callers without a guard.
            // UNVERIFIED(P2-4): needs cargo test -p dwowd --lib -- daemon_sync_integration
            let batch = sync_batch_len(max_peer_height.get(), next_height.get());
            let mut progressed = false;
            for peer in &mut sync_peers {
                let blocks = match peer.request_blocks(next_height, batch).await {
                    Ok(b) => b,
                    Err(_) => continue, // try the next peer
                };
                if blocks.is_empty() {
                    continue;
                }
                for block in &blocks {
                    // `OBL-C33`: the sites below are the ones where the *peer* is at fault — a block
                    // malformed, for the wrong network, or failing its own proof. Each scores that peer
                    // before stopping the pass, and at the limit the score keeps it out of every later
                    // dial (`LinearSyncClient::penalise`). Two sites are deliberately not scored: a
                    // request that times out (`Err(_) => continue` above — the spec's "simply skipped"),
                    // and an `accept_block` failure, which is scored nowhere because it may be a
                    // legitimate fork between two honest nodes, which the reorg path below handles.

                    // C1 contiguity guard.
                    if block.header.height != next_height {
                        warn!(target: "dwowd::task::consensus_linear_init_task",
                            "Peer sent block at height {} but expected {}",
                            block.header.height, next_height);
                        client.penalise(peer.url());
                        break;
                    }
                    // Genesis magic-byte check (defense-in-depth).
                    if block.header.height == BlockHeight::GENESIS
                        && &block.header.anchor_tx_id[0..4] != &magic[..] {
                        warn!(target: "dwowd::task::consensus_linear_init_task",
                            "Genesis magic bytes mismatch — wrong network");
                        client.penalise(peer.url());
                        break;
                    }
                    // PoTB pre-filter (skip for genesis).
                    if block.header.height > BlockHeight::GENESIS {
                        if let Err(e) = dwow_chain::proof_of_token_balance::verify_proof_of_token_balance(block) {
                            warn!(target: "dwowd::task::consensus_linear_init_task",
                                "Synced block at height {} failed proof-of-token-balance: {}",
                                block.header.height, e);
                            client.penalise(peer.url());
                            break;
                        }
                    }
                    // Future-timestamp policy, at the sync path too (`OBL-C120`).
                    // The relay path refuses to *forward* a block dated beyond the bound; this is the
                    // other way a block enters a node, and the same node-local policy applies. It sits
                    // beside the PoTB pre-filter above for the same reason it sits before the VM in the
                    // relay path: it is cheap and needs no VM. This is an early pre-filter; the
                    // authoritative admission checks are `accept_block_with_mempool` and
                    // `activate_best_chain` in `block_acceptor.rs`, the latter covering the competing
                    // fork blocks `reorg_to_heavier_chain` fetches outside this loop. What it prevents
                    // is in the row — one block dated far ahead aborts every retarget window containing
                    // it, freezing difficulty adjustment for up to ten blocks. A peer that serves one is
                    // the peer's problem rather than a local one, so it is scored like the PoTB failure
                    // above.
                    let local_now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    if let Err(e) = dwow_chain::validation::check_future_timestamp(
                        block.header.timestamp,
                        local_now,
                        dwow_chain::validation::MAX_FUTURE_SECS,
                    ) {
                        warn!(target: "dwowd::task::consensus_linear_init_task",
                            "Refusing synced block at height {} on the future-timestamp policy: {}",
                            block.header.height, e);
                        client.penalise(peer.url());
                        break;
                    }
                    let rx_flags = randomx::RandomXFlags::get_recommended_flags()
                        & !randomx::RandomXFlags::JIT;
                    let Ok(rx_cache) = blockchain.get_cache(block.header.randomx_key) else {
                        warn!(target: "dwowd::task::consensus_linear_init_task",
                            "RandomX cache alloc failed at height {} — local failure, retrying",
                            block.header.height);
                        break;
                    };
                    let Ok(vm) = randomx::RandomXVM::new(rx_flags, Some(rx_cache), None) else {
                        warn!(target: "dwowd::task::consensus_linear_init_task",
                            "RandomX VM alloc failed at height {} — local failure, retrying",
                            block.header.height);
                        break;
                    };
                    let vm = Arc::new(std::sync::Mutex::new(vm));
                    if block.header.height.pred().is_none() {
                        warn!(target: "dwowd::task::consensus_linear_init_task",
                            "Peer sent block at pre-genesis height 0 — skipping");
                        client.penalise(peer.url());
                        break;
                    }
                    // OBL-C34: the genesis a peer hands us **is** the chain's identity, so it is
                    // checked against the compiled-in pin before anything is adopted from it. The
                    // four magic bytes checked above are a network label, not a trust anchor: a
                    // peer that knows the magic can present any genesis it likes. This loop is
                    // where a node running `CREATE_GENESIS=false` adopts one — every miner and
                    // observer takes this path — and `check_genesis_pin`'s own doc says the pin
                    // "has to bite on the path that creates *and adopts* a chain", which was only
                    // true of the creating half.
                    //
                    // It sits here rather than beside the magic check because it needs the hash, and
                    // the hash is RandomX over the header: it costs the cache this block needs
                    // anyway, which is allocated immediately above. And it is here rather than in
                    // `accept_block`, which is also the tests' fixture path, where a pin failure
                    // would be indistinguishable from the test's own failure.
                    //
                    // A mismatch is the peer's problem, not a local one, so it drops this peer and
                    // lets the outer loop try the next rather than aborting sync.
                    //
                    // The decision itself is `admit_received_genesis` below, extracted so it can be
                    // driven with a genesis this build did not create; see that function.
                    if block.header.height == BlockHeight::GENESIS {
                        let genesis_hash = {
                            let guard = vm.lock().unwrap_or_else(|e| e.into_inner());
                            block.hash_with_vm(&guard)
                        };
                        match genesis_hash {
                            Ok(hash) => {
                                if let Err(e) = admit_received_genesis(block, &hash) {
                                    warn!(target: "dwowd::task::consensus_linear_init_task",
                                        "Genesis received from a peer does not match the compiled-in pin, \
                                         so nothing was adopted from it: {e}");
                                    client.penalise(peer.url());
                                    break;
                                }
                            }
                            Err(e) => {
                                // Local: hashing failed with a VM this node built, so this says nothing
                                // about the peer and is deliberately not scored (`OBL-C33`).
                                warn!(target: "dwowd::task::consensus_linear_init_task",
                                    "Genesis hash failed at height {} — local failure, retrying: {e}",
                                    block.header.height);
                                break;
                            }
                        }
                    }
                    match accept_block_with_mempool(&blockchain, block, &[], &vm, block.header.target, None, node.mempool.as_ref()) {
                        Ok(outcome) => match outcome {
                            dwow_chain::BlockConnectOutcome::CanonicalExtension { .. }
                            | dwow_chain::BlockConnectOutcome::AlreadyKnown => {
                                next_height = block.header.height.succ();
                                progressed = true;
                            }
                            _ => break, // competing/uncle — stop this pass, never reorg
                        },
                        Err(e) => {
                            warn!(target: "dwowd::task::consensus_linear_init_task",
                                "Failed to apply synced block at height {}: {}",
                                block.header.height, e);
                            // Sync-path reorg: the block may build on a competing
                            // chain we do not hold. Fetch it and, if heavier,
                            // switch to it (Bitcoin ActivateBestChain).
                            match reorg_to_heavier_chain(&blockchain, block, peer, node.mempool.as_ref()).await {
                                ReorgOutcome::Applied => {
                                    match accept_block_with_mempool(&blockchain, block, &[], &vm, block.header.target, None, node.mempool.as_ref()) {
                                        Ok(dwow_chain::BlockConnectOutcome::CanonicalExtension { .. })
                                        | Ok(dwow_chain::BlockConnectOutcome::AlreadyKnown) => {
                                            next_height = block.header.height.succ();
                                            progressed = true;
                                        }
                                        Ok(_) => break,
                                        Err(e2) => {
                                            warn!(target: "dwowd::task::consensus_linear_init_task",
                                                "Reorg applied but extension still failed at height {}: {}",
                                                block.header.height, e2);
                                        }
                                    }
                                }
                                ReorgOutcome::NotHeavier => {
                                    debug!(target: "dwowd::task::consensus_linear_init_task",
                                        "Reorg skipped: competing chain not heavier at height {}",
                                        block.header.height);
                                }
                                ReorgOutcome::Failed => {
                                    warn!(target: "dwowd::task::consensus_linear_init_task",
                                        "Reorg attempt failed at height {}", block.header.height);
                                }
                            }
                            break;
                        }
                    }
                }
                if progressed {
                    break;
                }
            }
            if !progressed {
                break;
            }
        }

        // LOCAL caught-up + a SEPARATE mining gate (Bitcoin IsInitialBlockDownload).
        // Computed AFTER the pull so it reflects the post-pull height.
        let caught_up = blockchain.get_height() >= max_peer_height;
        let mine = caught_up && (authority || !sync_peers.is_empty());
        // OBL-C56: the miner holds this gate from its CaughtUp re-check through block
        // acceptance. Taking it while storing the new state makes the transition atomic with
        // the mining act: it cannot land between the check and the accept.
        let _mining_gate = node.mining_state.mining_gate.lock().await;
        node.mining_state.sync_state.store(
            if mine { SyncState::CaughtUp as u8 } else { SyncState::Behind as u8 },
            Ordering::SeqCst,
        );
    }
}
