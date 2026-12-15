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

//! Daemon (mining node + observer) sync integration test.
//!
//! Two real daemon nodes over in-process loopback P2P: an authority node
//! (genesis + blocks) serves, and a fresh non-authority node runs
//! `consensus_linear_init_task` to PULL to the authority's tip. Asserts the
//! Python model's convergence invariant (equal block hash at every height).
//!
//! This is the same pull path the observer exercises (an observer is a
//! non-authority node without `miner_task`; `consensus_linear_init_task` is
//! identical). Run with:
//!   RAYON_NUM_THREADS=10 RUST_MIN_STACK=67108864 \
//!     cargo test -p dwowd --lib -- daemon_sync_integration

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use url::Url;

use dwow_core::net::settings::{MagicBytes, NetworkProfile, Settings};
use dwow_core::net::P2p;
use dwow_sdk::blockchain::BlockHeight;

use crate::tests::genesis::GenesisHarness;
use crate::Network;

/// Unique suffix for the temp keys.toml — both daemon_sync tests run in the same
/// process (same `std::process::id()`), so a bare PID would collide and one test
/// would delete the other's keys file mid-run.
static KEYS_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Pick an ephemeral loopback TCP port (same trick as src/net/tests.rs).
fn get_free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

/// Minimal plain-tcp P2P settings for an in-process loopback node.
/// The magic bytes MUST equal the chain magic: the daemon's genesis check
/// compares the synced genesis anchor_tx_id[0..4] against the node's P2P
/// magic_bytes (consensus_linear.rs genesis check).
fn loopback_settings(inbound: Option<u16>, peers: Vec<Url>, magic: [u8; 4]) -> Settings {
    let mut profiles = std::collections::HashMap::new();
    profiles.insert(
        "tcp+tls".to_string(),
        NetworkProfile { outbound_connect_timeout: 2, ..Default::default() },
    );
    let inbound_addrs = inbound
        .map(|p| vec![Url::parse(&format!("tcp+tls://127.0.0.1:{p}")).unwrap()])
        .unwrap_or_default();
    Settings {
        localnet: true,
        p2p_local: true,
        inbound_addrs: inbound_addrs.clone(),
        external_addrs: inbound_addrs,
        peers,
        seeds: vec![],
        inbound_connections: if inbound.is_some() { usize::MAX } else { 0 },
        active_profiles: vec!["tcp+tls".to_string()],
        magic_bytes: MagicBytes(magic),
        profiles,
        ..Default::default()
    }
}

/// Build a real authority chain: genesis (height 1) + one coinbase (height 2).
/// Returns the chain state and the temp keys.toml path.
async fn build_authority_chain() -> (Arc<dwow_chain::CChainState>, std::path::PathBuf) {
    use dwow_chain::{Block, BlockHeader, Miner, PowSource, Transaction, compute_merkle_root};
    use dwow_sdk::blockchain::expected_reward;

    let har = GenesisHarness::new().expect("GenesisHarness");

    let keys_toml = "[node0]\nwallet_secret = \
        \"755c6e8a21b3e15f146ba636a146c228b5f91202fc7e0bb0065efdd9fd685405\"\n\
        [node1]\nwallet_secret = \
        \"0200000000000000000000000000000000000000000000000000000000000000\"\n";
    let keys_path = std::env::temp_dir().join(format!(
        "dwow_daemon_sync_{}_{}.toml",
        std::process::id(),
        KEYS_COUNTER.fetch_add(1, Ordering::Relaxed),
    ));
    std::fs::write(&keys_path, keys_toml).expect("write test keys");

    let miner_mgr = crate::accounts::AccountManager::open(
        &keys_path, Network::Testnet, "node0",
    ).expect("open miner AccountManager");
    let chain_magic = crate::tests::modules::chain_setup::DRKW_MAGIC;

    // Block 1: genesis.
    let recipient_1 = crate::accounts::MiningRecipient::from_account(
        &miner_mgr, BlockHeight::new(1),
    ).expect("MiningRecipient height 1");
    crate::init_genesis(&har.chain_state, recipient_1, chain_magic)
        .await.expect("init_genesis");

    // Block 2: post-genesis coinbase.
    let height_2 = BlockHeight::new(2);
    let reward_2 = expected_reward(height_2);
    let recipient_2 = crate::accounts::MiningRecipient::from_account(
        &miner_mgr, height_2,
    ).expect("MiningRecipient height 2");
    let miner_pk_2 = recipient_2.public().to_bytes();
    let (coinbase_2, pow_reward_call_2, _blind_2) =
        crate::registry::model::build_linear_coinbase(
            recipient_2, reward_2, &har.chain_state, height_2,
        ).await.expect("build_linear_coinbase height 2");
    let coinbase_tx_2 = Transaction {
        version: dwow_sdk::blockchain::BlockVersion::CURRENT,
        inputs: vec![],
        outputs: vec![],
        contract_calls: vec![pow_reward_call_2],
        lock_time: 0,
        nullifiers: vec![coinbase_2.nullifier],
        witness: vec![],
    };
    let prev = har.chain_state.get_latest_block().expect("get_latest_block");
    let prev_hash = har.chain_state.hash_block_with_cached_vm(&prev).expect("hash failed");
    let header_2 = BlockHeader {
        fee_window_flags: dwow_chain::fee_window::FeeWindowFlags::default(),
        version: dwow_sdk::blockchain::BlockVersion::CURRENT,
        previous: prev_hash,
        merkle_root: compute_merkle_root(&[coinbase_tx_2.clone()]),
        timestamp: dwow_sdk::blockchain::BlockTimestamp::new(120),
        target: dwow_sdk::blockchain::BlockTarget::MAX,
        nonce: 0,
        height: height_2,
        uncle_merkle_root: [0u8; 32],
        total_reward: reward_2,
        randomx_key: Miner::derive_key_from_height(height_2),
        miner: miner_pk_2,
        commitment_merkle_root: [0u8; 32],
        nullifier_root: [0u8; 32],
        anchor_tx_id: [0u8; 32],
        anchor_monero_height: dwow_sdk::blockchain::MoneroBlockHeight::new(0),
        anchor_monero_hash: [0u8; 32],
        finality_flags: 0,
        pow_source: PowSource::Native,
        anchor_owner: [0u8; 32],
        caribina_anchor: None,
    };
    let block_2 = Block { header: header_2, transactions: vec![coinbase_tx_2] };
    let rx_flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
    let rx_cache = randomx::RandomXCache::new(rx_flags, &block_2.header.randomx_key)
        .expect("RandomXCache height 2");
    let vm = Arc::new(std::sync::Mutex::new(
        randomx::RandomXVM::new(rx_flags, Some(rx_cache), None).expect("RandomXVM height 2"),
    ));
    crate::block_acceptor::accept_block(
        &har.chain_state, &block_2, &[], &vm,
        dwow_sdk::blockchain::BlockTarget::MAX, None,
    ).expect("accept_block height 2");

    (har.chain_state, keys_path)
}

/// A non-authority node pulls blocks from an authority node and converges to
/// the same chain (equal block hash at every height).
#[test]
fn test_daemon_pull_sync_converges() {
    dwow_native_token_contract::enable_deterministic_zk();

    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let chain_magic = crate::tests::modules::chain_setup::DRKW_MAGIC;

        // ── Authority chain ────────────────────────────────────────────────
        let (authority_chain, keys_path) = build_authority_chain().await;
        let authority_height = authority_chain.get_height();
        assert_eq!(authority_height, BlockHeight::new(2));

        // ── Executor (runs P2P + sync task) ─────────────────────────────────
        let ex: Arc<smol::Executor<'static>> = Arc::new(smol::Executor::new());
        let (signal, shutdown) = smol::channel::unbounded::<()>();
        let ex_thread = {
            let ex = ex.clone();
            std::thread::spawn(move || {
                let _ = smol::future::block_on(ex.run(shutdown.recv()));
            })
        };

        // ── Serving node A: P2P + unified SyncServer (port+2) ──────────────
        let port_a = get_free_port();
        let serving_p2p = P2p::new(
            loopback_settings(Some(port_a), vec![], chain_magic), ex.clone(),
        ).await.expect("serving P2p::new");
        serving_p2p.clone().start().await.expect("serving P2p::start");
        // Serve the unified sync rail on port+2, matching what node B dials.
        let mut sync_addr_a = Url::parse(&format!("tcp+tls://127.0.0.1:{port_a}")).unwrap();
        if let Some(p) = sync_addr_a.port() {
            let _ = sync_addr_a.set_port(Some(p + dwow_chain::sync_connection::SYNC_PORT_OFFSET));
        }
        let sync_server_a = dwow_chain::sync_connection::SyncServer::listen(
            sync_addr_a, chain_magic, authority_chain.clone(), None,
        ).await.expect("SyncServer::listen");
        smol::spawn(async move { let _ = sync_server_a.run().await; }).detach();

        // ── Syncing node B: fresh empty chain + consensus init task ─────────
        let syncing_chain = GenesisHarness::new_without_contracts()
            .expect("GenesisHarness empty").chain_state;
        let url_a = Url::parse(&format!("tcp+tls://127.0.0.1:{port_a}")).unwrap();
        let settings_b = loopback_settings(None, vec![url_a], chain_magic);

        let sync_state = Arc::new(AtomicU8::new(crate::SyncState::Behind as u8));
        let p2p_handler = crate::proto::DwowP2pHandler::init(
            &settings_b, &ex, Some(syncing_chain.clone()), None, None, None,
        ).await.expect("DwowP2pHandler::init");

        let registry = crate::registry::DwowMinersRegistry::init_linear(
            Network::Testnet, syncing_chain.clone(),
        ).await.expect("DwowMinersRegistry::init_linear");

        let account_mgr = crate::accounts::AccountManager::open(
            &keys_path, Network::Testnet, "node0",
        ).expect("open AccountManager");

        let node_b = crate::DwowNode::new(
            Some(syncing_chain.clone()),
            None,
            p2p_handler,
            registry,
            HashMap::new(),
            true,
            0,
            Arc::new(smol::lock::RwLock::new(account_mgr)),
            sync_state,
        ).await.expect("DwowNode::new");

        node_b.p2p_handler.start(&ex, &node_b).await.expect("DwowP2pHandler::start");

        let config = crate::task::consensus_linear::ConsensusInitTaskConfig {
            skip_sync: false,
            genesis_authority: None,
        };
        let task_node = node_b.clone();
        let task_ex = ex.clone();
        ex.spawn(async move {
            let _ = crate::task::consensus_linear::consensus_linear_init_task(
                task_node, config, task_ex,
            ).await;
        }).detach();

        // ── Poll until B converges to A's height ────────────────────────────
        // The genesis block is a full 9-contract bootstrap: applying it on the
        // syncing node re-executes all deployments (~10 min in debug). Allow a
        // generous window, not 60s.
        let deadline = Instant::now() + Duration::from_secs(1800);
        loop {
            let h = syncing_chain.get_height();
            if h >= authority_height {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "daemon sync timed out: syncing node at height {} (target {}) after 900s",
                h.get(), authority_height.get(),
            );
            smol::Timer::after(Duration::from_millis(500)).await;
        }

        // ── Assert convergence: equal block hash at every height ────────────
        for h in 1u64..=authority_height.get() {
            let bh = BlockHeight::new(h);
            let a_block = authority_chain.get_block(bh).expect("authority block");
            let b_block = syncing_chain.get_block(bh).expect("synced block");
            let a_hash = authority_chain.hash_block_with_cached_vm(&a_block).expect("a hash");
            let b_hash = syncing_chain.hash_block_with_cached_vm(&b_block).expect("b hash");
            assert_eq!(a_hash, b_hash, "block hash mismatch at height {}", h);
        }

        // ── Cleanup ─────────────────────────────────────────────────────────
        drop(signal);
        ex_thread.join().expect("executor thread");
        let _ = std::fs::remove_file(&keys_path);
    });
}

/// Build (but do NOT accept) a coinbase block at `height` on `chain_state`,
/// with an explicit timestamp. Same production coinbase path as the miner.
/// Used to construct competing blocks for the reorg test.
async fn build_coinbase_block(
    chain_state: &Arc<dwow_chain::CChainState>,
    keys_path: &std::path::Path,
    height: BlockHeight,
    timestamp: u64,
    account: &str,
    parent: Option<blake3::Hash>,
) -> dwow_chain::Block {
    use dwow_chain::{Block, BlockHeader, Miner, PowSource, Transaction, compute_merkle_root};
    use dwow_sdk::blockchain::expected_reward;

    let miner_mgr = crate::accounts::AccountManager::open(
        keys_path, Network::Testnet, account,
    ).expect("open miner AccountManager");
    let reward = expected_reward(height);
    let recipient = crate::accounts::MiningRecipient::from_account(&miner_mgr, height)
        .expect("MiningRecipient");
    let miner_pk = recipient.public().to_bytes();
    let (coinbase, pow_reward_call, _blind) =
        crate::registry::model::build_linear_coinbase(recipient, reward, chain_state, height)
            .await.expect("build_linear_coinbase");
    let coinbase_tx = Transaction {
        version: dwow_sdk::blockchain::BlockVersion::CURRENT,
        inputs: vec![],
        outputs: vec![],
        contract_calls: vec![pow_reward_call],
        lock_time: 0,
        nullifiers: vec![coinbase.nullifier],
        witness: vec![],
    };
    let prev_hash = match parent {
        Some(h) => h,
        None => {
            let prev = chain_state.get_latest_block().expect("get_latest_block");
            chain_state.hash_block_with_cached_vm(&prev).expect("hash failed")
        }
    };
    // Compute the correct PoW target for this height — the difficulty adjusts
    // after each block, so a hardcoded MAX fails for height >= 4.
    let target = {
        let consensus = chain_state.consensus.lock().unwrap_or_else(|e| e.into_inner());
        consensus.get_next_work_required(&chain_state.store, height)
            .expect("get_next_work_required")
    };
    let header = BlockHeader {
        fee_window_flags: dwow_chain::fee_window::FeeWindowFlags::default(),
        version: dwow_sdk::blockchain::BlockVersion::CURRENT,
        previous: prev_hash,
        merkle_root: compute_merkle_root(&[coinbase_tx.clone()]),
        timestamp: dwow_sdk::blockchain::BlockTimestamp::new(timestamp),
        target,
        nonce: 0,
        height,
        uncle_merkle_root: [0u8; 32],
        total_reward: reward,
        randomx_key: Miner::derive_key_from_height(height),
        miner: miner_pk,
        commitment_merkle_root: [0u8; 32],
        nullifier_root: [0u8; 32],
        anchor_tx_id: [0u8; 32],
        anchor_monero_height: dwow_sdk::blockchain::MoneroBlockHeight::new(0),
        anchor_monero_hash: [0u8; 32],
        finality_flags: 0,
        pow_source: PowSource::Native,
        anchor_owner: [0u8; 32],
        caribina_anchor: None,
    };
    Block { header, transactions: vec![coinbase_tx] }
}

/// Mine a built block in place: set a nonce whose RandomX hash meets the block's
/// target. Required because difficulty adjusts off `u32::MAX` after the first few
/// blocks, so a hardcoded `nonce = 0` no longer passes PoW.
fn mine_block_in_place(block: &mut dwow_chain::Block) {
    let rx_flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
    let rx_cache = randomx::RandomXCache::new(rx_flags, &block.header.randomx_key)
        .expect("RandomXCache");
    let vm = std::sync::Arc::new(std::sync::Mutex::new(
        randomx::RandomXVM::new(rx_flags, Some(rx_cache), None).expect("RandomXVM"),
    ));
    let nonce = crate::tests::modules::uncle_helpers::mine_test_nonce(block, &vm, block.header.target)
        .expect("mine nonce");
    block.header.nonce = nonce;
}

/// Build and accept a coinbase block at `height` on `chain_state`, returning
/// the block (for later broadcast). Same production path as the miner.
async fn mine_coinbase_block(
    chain_state: &Arc<dwow_chain::CChainState>,
    keys_path: &std::path::Path,
    height: BlockHeight,
) -> dwow_chain::Block {
    let mut block = build_coinbase_block(chain_state, keys_path, height, height.get() * 120, "node0", None).await;
    mine_block_in_place(&mut block);
    let rx_flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
    let rx_cache = randomx::RandomXCache::new(rx_flags, &block.header.randomx_key)
        .expect("RandomXCache");
    let vm = Arc::new(std::sync::Mutex::new(
        randomx::RandomXVM::new(rx_flags, Some(rx_cache), None).expect("RandomXVM"),
    ));
    crate::block_acceptor::accept_block(
        chain_state, &block, &[], &vm,
        block.header.target, None,
    ).expect("accept_block");
    block
}

/// Build + mine (but do NOT accept) a coinbase block against `parent` (or the
/// chain tip if `parent` is `None`). Reused by the reorg tests to build a
/// competing chain whose `old_cumulative_commit` matches its real parent.
async fn build_mined_coinbase(
    chain_state: &Arc<dwow_chain::CChainState>,
    keys_path: &std::path::Path,
    height: BlockHeight,
    timestamp: u64,
    account: &str,
    parent: Option<blake3::Hash>,
) -> dwow_chain::Block {
    let mut block = build_coinbase_block(chain_state, keys_path, height, timestamp, account, parent).await;
    mine_block_in_place(&mut block);
    block
}

/// Accept a pre-built (already mined) block through the full production path,
/// returning the acceptance result instead of panicking on refusal.
fn try_accept_mined_block(
    chain_state: &Arc<dwow_chain::CChainState>,
    block: &dwow_chain::Block,
) -> dwow_core::Result<dwow_chain::BlockConnectOutcome> {
    let rx_flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
    let rx_cache = randomx::RandomXCache::new(rx_flags, &block.header.randomx_key).expect("RandomXCache");
    let vm = Arc::new(std::sync::Mutex::new(
        randomx::RandomXVM::new(rx_flags, Some(rx_cache), None).expect("RandomXVM"),
    ));
    crate::block_acceptor::accept_block(
        chain_state, block, &[], &vm,
        block.header.target, None,
    )
}

/// Accept a pre-built (already mined) block through the full production path.
fn accept_mined_block(chain_state: &Arc<dwow_chain::CChainState>, block: &dwow_chain::Block) {
    try_accept_mined_block(chain_state, block).expect("accept_block");
}

/// A miner broadcasts a freshly-mined block; a synced peer receives it via the
/// broadcast (push) path and applies it without a pull round-trip.
#[test]
fn test_daemon_broadcast_propagates() {
    dwow_native_token_contract::enable_deterministic_zk();

    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let chain_magic = crate::tests::modules::chain_setup::DRKW_MAGIC;

        // ── Authority chain: genesis + block 2 ─────────────────────────────
        let (authority_chain, keys_path) = build_authority_chain().await;

        // ── Executor ───────────────────────────────────────────────────────
        let ex: Arc<smol::Executor<'static>> = Arc::new(smol::Executor::new());
        let (signal, shutdown) = smol::channel::unbounded::<()>();
        let ex_thread = {
            let ex = ex.clone();
            std::thread::spawn(move || {
                let _ = smol::future::block_on(ex.run(shutdown.recv()));
            })
        };

        // ── Serving/mining node A ──────────────────────────────────────────
        let port_a = get_free_port();
        let p2p_a = P2p::new(
            loopback_settings(Some(port_a), vec![], chain_magic), ex.clone(),
        ).await.expect("A P2p::new");
        p2p_a.clone().start().await.expect("A P2p::start");
        // Serve the unified sync rail on port+2, matching what node B dials.
        let mut sync_addr_a = Url::parse(&format!("tcp+tls://127.0.0.1:{port_a}")).unwrap();
        if let Some(p) = sync_addr_a.port() {
            let _ = sync_addr_a.set_port(Some(p + dwow_chain::sync_connection::SYNC_PORT_OFFSET));
        }
        let sync_server_a = dwow_chain::sync_connection::SyncServer::listen(
            sync_addr_a, chain_magic, authority_chain.clone(), None,
        ).await.expect("SyncServer::listen");
        smol::spawn(async move { let _ = sync_server_a.run().await; }).detach();

        // ── Syncing node B (pulls to height 2) ─────────────────────────────
        let syncing_chain = GenesisHarness::new_without_contracts()
            .expect("GenesisHarness empty").chain_state;
        let url_a = Url::parse(&format!("tcp+tls://127.0.0.1:{port_a}")).unwrap();
        let settings_b = loopback_settings(None, vec![url_a], chain_magic);
        let sync_state = Arc::new(AtomicU8::new(crate::SyncState::Behind as u8));
        let p2p_handler = crate::proto::DwowP2pHandler::init(
            &settings_b, &ex, Some(syncing_chain.clone()), None, None, None,
        ).await.expect("DwowP2pHandler::init");
        let registry = crate::registry::DwowMinersRegistry::init_linear(
            Network::Testnet, syncing_chain.clone(),
        ).await.expect("registry");
        let account_mgr = crate::accounts::AccountManager::open(
            &keys_path, Network::Testnet, "node0",
        ).expect("AccountManager");
        let node_b = crate::DwowNode::new(
            Some(syncing_chain.clone()), None, p2p_handler, registry,
            HashMap::new(), true, 0, Arc::new(smol::lock::RwLock::new(account_mgr)),
            sync_state.clone(),
        ).await.expect("DwowNode::new");
        node_b.p2p_handler.start(&ex, &node_b).await.expect("DwowP2pHandler::start");

        // Register B's broadcast receive handler so it can apply pushed blocks.
        let broadcast_b = crate::proto::LinearBroadcastHandler::init(
            &node_b.p2p_handler.p2p, syncing_chain.clone(), None,
        ).await;
        broadcast_b.start(&ex).await.expect("B LinearBroadcastHandler::start");

        let config = crate::task::consensus_linear::ConsensusInitTaskConfig {
            skip_sync: false,
            genesis_authority: None,
        };
        let task_node = node_b.clone();
        let task_ex = ex.clone();
        ex.spawn(async move {
            let _ = crate::task::consensus_linear::consensus_linear_init_task(
                task_node, config, task_ex,
            ).await;
        }).detach();

        // Wait for B to pull to height 2 (genesis re-execution is ~10 min).
        let deadline = Instant::now() + Duration::from_secs(1800);
        loop {
            if syncing_chain.get_height() >= BlockHeight::new(2) { break; }
            assert!(Instant::now() < deadline, "B never pulled to height 2");
            smol::Timer::after(Duration::from_millis(500)).await;
        }

        // ── A mines block 3 and broadcasts it ──────────────────────────────
        let block_3 = mine_coinbase_block(&authority_chain, &keys_path, BlockHeight::new(3)).await;
        crate::proto::linear_broadcast::broadcast_block(&p2p_a, block_3, vec![]).await;

        // ── Assert B applies the broadcast block (push, not pull) ──────────
        let deadline = Instant::now() + Duration::from_secs(1800);
        loop {
            if syncing_chain.get_height() >= BlockHeight::new(3) { break; }
            assert!(Instant::now() < deadline, "B never applied broadcast block 3");
            smol::Timer::after(Duration::from_millis(500)).await;
        }
        let a3 = authority_chain.get_block(BlockHeight::new(3)).expect("a3");
        let b3 = syncing_chain.get_block(BlockHeight::new(3)).expect("b3");
        assert_eq!(
            authority_chain.hash_block_with_cached_vm(&a3).unwrap(),
            syncing_chain.hash_block_with_cached_vm(&b3).unwrap(),
            "broadcast block hash mismatch at height 3",
        );

        drop(signal);
        ex_thread.join().expect("executor thread");
        let _ = std::fs::remove_file(&keys_path);
    });
}

/// A syncing node adopts the authority's chain (hash-equal at every shared
/// height) and its `sync_state` reaches `CaughtUp` only after sync completes.
/// This is the deterministic-startup invariant (node-startup-spec.md §2): a
/// `miner` node is an observer until `CaughtUp`, so its mining gate stays
/// closed while behind. We assert the gate directly (via `sync_state`) rather
/// than running the unbounded `miner_task`.
#[test]
fn test_sync_state_gates_mining_until_caught_up() {
    dwow_native_token_contract::enable_deterministic_zk();

    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let chain_magic = crate::tests::modules::chain_setup::DRKW_MAGIC;

        let (authority_chain, keys_path) = build_authority_chain().await;
        let authority_height = authority_chain.get_height();
        assert_eq!(authority_height, BlockHeight::new(2));

        let ex: Arc<smol::Executor<'static>> = Arc::new(smol::Executor::new());
        let (signal, shutdown) = smol::channel::unbounded::<()>();
        let ex_thread = {
            let ex = ex.clone();
            std::thread::spawn(move || {
                let _ = smol::future::block_on(ex.run(shutdown.recv()));
            })
        };

        // ── Serving node A (static authority chain) ─────────────────────────
        let port_a = get_free_port();
        let serving_p2p = P2p::new(
            loopback_settings(Some(port_a), vec![], chain_magic), ex.clone(),
        ).await.expect("serving P2p::new");
        serving_p2p.clone().start().await.expect("serving P2p::start");
        let mut sync_addr_a = Url::parse(&format!("tcp+tls://127.0.0.1:{port_a}")).unwrap();
        if let Some(p) = sync_addr_a.port() {
            let _ = sync_addr_a.set_port(Some(p + dwow_chain::sync_connection::SYNC_PORT_OFFSET));
        }
        let sync_server_a = dwow_chain::sync_connection::SyncServer::listen(
            sync_addr_a, chain_magic, authority_chain.clone(), None,
        ).await.expect("SyncServer::listen");
        smol::spawn(async move { let _ = sync_server_a.run().await; }).detach();

        // ── Mining node B (fresh chain + miner task ENABLED) ─────────────────
        let syncing_chain = GenesisHarness::new_without_contracts()
            .expect("GenesisHarness empty").chain_state;
        let url_a = Url::parse(&format!("tcp+tls://127.0.0.1:{port_a}")).unwrap();
        let settings_b = loopback_settings(None, vec![url_a], chain_magic);
        let sync_state = Arc::new(AtomicU8::new(crate::SyncState::Behind as u8));
        let p2p_handler = crate::proto::DwowP2pHandler::init(
            &settings_b, &ex, Some(syncing_chain.clone()), None, None, None,
        ).await.expect("DwowP2pHandler::init");
        let registry = crate::registry::DwowMinersRegistry::init_linear(
            Network::Testnet, syncing_chain.clone(),
        ).await.expect("registry");
        let account_mgr = crate::accounts::AccountManager::open(
            &keys_path, Network::Testnet, "node0",
        ).expect("AccountManager");
        let node_b = crate::DwowNode::new(
            Some(syncing_chain.clone()), None, p2p_handler, registry,
            HashMap::new(), true, 0, Arc::new(smol::lock::RwLock::new(account_mgr)),
            sync_state,
        ).await.expect("DwowNode::new");
        node_b.p2p_handler.start(&ex, &node_b).await.expect("DwowP2pHandler::start");

        let config = crate::task::consensus_linear::ConsensusInitTaskConfig {
            skip_sync: false,
            genesis_authority: None,
        };
        let task_node = node_b.clone();
        let task_ex = ex.clone();
        ex.spawn(async move {
            let _ = crate::task::consensus_linear::consensus_linear_init_task(
                task_node, config, task_ex,
            ).await;
        }).detach();

        // Mining gate is closed before sync: a `miner` node would be paused
        // here (node-startup-spec.md §2: observer until CaughtUp).
        assert_ne!(
            crate::SyncState::load(&node_b.mining_state.sync_state),
            crate::SyncState::CaughtUp,
            "sync_state must not be CaughtUp before the chain is synced",
        );

        // ── Wait for B to sync to the authority tip ─────────────────────────
        let deadline = Instant::now() + Duration::from_secs(1800);
        loop {
            if syncing_chain.get_height() >= authority_height {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "miner never synced to authority tip ({} vs {})",
                syncing_chain.get_height().get(), authority_height.get(),
            );
            smol::Timer::after(Duration::from_millis(500)).await;
        }

        // ── Assert adoption: hash-equal at every shared height (no fork) ────
        for h in 1u64..=authority_height.get() {
            let bh = BlockHeight::new(h);
            let a_block = authority_chain.get_block(bh).expect("authority block");
            let b_block = syncing_chain.get_block(bh).expect("synced block");
            let a_hash = authority_chain.hash_block_with_cached_vm(&a_block).unwrap();
            let b_hash = syncing_chain.hash_block_with_cached_vm(&b_block).unwrap();
            assert_eq!(a_hash, b_hash, "forked: hash mismatch at height {}", h);
        }

        // Mining gate is open after sync: sync_state reaches CaughtUp.
        assert_eq!(
            crate::SyncState::load(&node_b.mining_state.sync_state),
            crate::SyncState::CaughtUp,
            "sync_state must be CaughtUp after syncing to the authority tip",
        );

        drop(signal);
        ex_thread.join().expect("executor thread");
        let _ = std::fs::remove_file(&keys_path);
    });
}

/// F2/F3: a divergent node reorgs onto the competing chain via
/// `activate_best_chain` (Bitcoin `DisconnectBlock`/`ConnectBlock`). Two valid
/// block-3 candidates share parent block 2; the chain adopts the competing one
/// after disconnect + cumulative-commit rollback + reconnect.
#[test]
fn test_activate_best_chain_adopts_competing_block() {
    dwow_native_token_contract::enable_deterministic_zk();

    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await; // genesis + block 2

        // Two valid block-3 candidates built against the SAME parent (block 2);
        // they use DIFFERENT miners (node0 vs node1), so their coinbase
        // commitments (and hashes) genuinely differ — a real competing fork.
        let block_3_a = build_coinbase_block(&chain, &keys_path, BlockHeight::new(3), 300, "node0", None).await;
        let block_3_b = build_coinbase_block(&chain, &keys_path, BlockHeight::new(3), 400, "node1", None).await;
        assert_ne!(
            chain.hash_block_with_cached_vm(&block_3_a).unwrap(),
            chain.hash_block_with_cached_vm(&block_3_b).unwrap(),
            "competing blocks must differ (different timestamp)",
        );

        // Accept candidate A first — it becomes the canonical tip at height 3.
        let rx_flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
        let rx_cache = randomx::RandomXCache::new(rx_flags, &block_3_a.header.randomx_key)
            .expect("RandomXCache");
        let vm = Arc::new(std::sync::Mutex::new(
            randomx::RandomXVM::new(rx_flags, Some(rx_cache), None).expect("RandomXVM"),
        ));
        crate::block_acceptor::accept_block(
            &chain, &block_3_a, &[], &vm, block_3_a.header.target, None,
        ).expect("accept block 3a");
        assert_eq!(chain.get_height(), BlockHeight::new(3));

        // Reorg: adopt the competing block 3b (fork point = block 2).
        crate::block_acceptor::activate_best_chain(
            &chain, &[block_3_b.clone()], BlockHeight::new(2), None,
            // No mempool in this harness: the displaced transactions have nowhere to go (`OBL-C44`).
            None,
        ).expect("activate_best_chain");

        // The canonical tip must now be block 3b (height unchanged).
        assert_eq!(chain.get_height(), BlockHeight::new(3));
        let tip = chain.get_latest_block().expect("tip");
        let tip_hash = chain.hash_block_with_cached_vm(&tip).unwrap();
        let b_hash = chain.hash_block_with_cached_vm(&block_3_b).unwrap();
        assert_eq!(tip_hash, b_hash, "chain must adopt the competing block after reorg");

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// Extract the coinbase (PoWRewardV1) claim nullifier + Poseidon commitment from
/// a built block, for reorg state-consistency assertions.
fn coinbase_nullifier_and_commitment(
    block: &dwow_chain::Block,
) -> (dwow_chain::Nullifier, dwow_chain::Commitment) {
    let call = &block.transactions[0].contract_calls[0];
    let params = dwow_native_token_contract::model::PoWRewardParamsV1::decode(&call.data[1..])
        .expect("decode PoWRewardParamsV1");
    (
        params.nullifier,
        dwow_chain::Commitment::from_base(params.output.commitment.inner()),
    )
}

/// A reorg must leave chain state identical to a direct-connect: the displaced
/// block's coinbase nullifier/commitment are fully reversed, and the competing
/// block's are connected. This is the invariant the nullifier-divergence bug
/// (stale `spent_nullifiers` entry after reorg) violated.
#[test]
fn test_reorg_state_consistency() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await; // genesis + block 2

        let block_3_a = build_coinbase_block(&chain, &keys_path, BlockHeight::new(3), 300, "node0", None).await;
        let block_3_b = build_coinbase_block(&chain, &keys_path, BlockHeight::new(3), 400, "node1", None).await;
        let (nf_a, c_a) = coinbase_nullifier_and_commitment(&block_3_a);
        let (nf_b, c_b) = coinbase_nullifier_and_commitment(&block_3_b);

        // Accept 3a — canonical tip at 3 carrying 3a's coinbase state.
        let rx_flags = randomx::RandomXFlags::get_recommended_flags() & !randomx::RandomXFlags::JIT;
        let rx_cache = randomx::RandomXCache::new(rx_flags, &block_3_a.header.randomx_key).expect("cache");
        let vm = Arc::new(std::sync::Mutex::new(
            randomx::RandomXVM::new(rx_flags, Some(rx_cache), None).expect("vm"),
        ));
        crate::block_acceptor::accept_block(
            &chain, &block_3_a, &[], &vm, block_3_a.header.target, None,
        ).expect("accept 3a");
        assert_eq!(chain.get_height(), BlockHeight::new(3));
        assert_eq!(chain.nullifier_height(&nf_a), Some(BlockHeight::new(3)));
        assert!(chain.has_commitment(&c_a));

        // Reorg onto 3b (fork point = block 2).
        crate::block_acceptor::activate_best_chain(
            &chain, &[block_3_b.clone()], BlockHeight::new(2), None,
            // No mempool in this harness: the displaced transactions have nowhere to go (`OBL-C44`).
            None,
        ).expect("activate_best_chain");

        // Displaced 3a fully reversed; competing 3b connected.
        assert_eq!(chain.nullifier_height(&nf_a), None, "3a coinbase nullifier must be reversed");
        assert!(!chain.has_commitment(&c_a), "3a coinbase commitment must be reversed");
        assert_eq!(chain.nullifier_height(&nf_b), Some(BlockHeight::new(3)), "3b coinbase nullifier must be connected");
        assert!(chain.has_commitment(&c_b), "3b coinbase commitment must be connected");
        assert_eq!(chain.get_height(), BlockHeight::new(3));

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// Disconnect must restore the PoW target: after disconnecting block 4, the
/// cached fast path (`get_next_work_required`) must reproduce the target block 4
/// was mined against, from blocks 1..3.
#[test]
fn test_disconnect_target_rollback() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await; // genesis + block 2

        mine_coinbase_block(&chain, &keys_path, BlockHeight::new(3)).await;
        let block_4 = mine_coinbase_block(&chain, &keys_path, BlockHeight::new(4)).await;
        let block_4_target = block_4.header.target;

        chain.disconnect_block(BlockHeight::new(4)).expect("disconnect 4");

        let recomputed = {
            let consensus = chain.consensus.lock().unwrap_or_else(|e| e.into_inner());
            consensus.get_next_work_required(&chain.store, BlockHeight::new(4))
                .expect("get_next_work_required(4)")
        };
        assert_eq!(recomputed, block_4_target, "disconnect must restore the height-4 target");

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// The sled `nullifiers` tree must store a coinbase claim nullifier as kind 0
/// (claim), not kind 1 (spend) — otherwise a restart restores it into
/// `spent_nullifiers` and the coinbase becomes unspendable.
#[test]
fn test_coinbase_nullifier_sled_kind() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await; // genesis + block 2

        let block_2 = chain.get_block(BlockHeight::new(2)).expect("block 2");
        let (nf_2, _c_2) = coinbase_nullifier_and_commitment(&block_2);

        let sled_val = chain.store.nullifiers
            .get(nf_2.to_bytes())
            .expect("sled get")
            .expect("nullifier present in sled");
        assert_eq!(sled_val[0], 0, "coinbase claim nullifier must be kind 0 (claim) in the sled tree");

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// The LIVE reorg trigger path: `accept_block` → `detect_reorg` →
/// `ReorgSignal::Heavier` → `activate_best_chain` → re-accept the extension.
/// Every prior reorg test calls `activate_best_chain` directly, bypassing the
/// fork-selection decision. This drives it through `accept_block` for real.
#[test]
fn test_accept_block_reorgs_onto_heavier_chain() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await; // genesis + block 2

        // Competing chain [3b, 4b] built against its own state (juggling):
        // temporarily promote 3b, build 4b against it, then revert.
        let block_3b = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(3), 300, "node1", None).await;
        accept_mined_block(&chain, &block_3b); // tip = 3b
        let block_4b = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(4), 400, "node1", None).await;
        chain.disconnect_block(BlockHeight::new(3)).expect("disconnect 3b");

        // Canonical chain [1, 2, 3a].
        let block_3a = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(3), 500, "node0", None).await;
        accept_mined_block(&chain, &block_3a); // tip = 3a
        let (nf_a, c_a) = coinbase_nullifier_and_commitment(&block_3a);
        let (nf_b, c_b) = coinbase_nullifier_and_commitment(&block_3b);

        // 3b is now a competing block at height 3 — store it so detect_reorg finds it.
        chain.store_competing_block(&block_3b, BlockHeight::new(3)).expect("store competing 3b");

        // Accept 4b: this must trigger detect_reorg → Heavier → activate_best_chain([3b])
        // → re-accept 4b, all through the live path.
        accept_mined_block(&chain, &block_4b);

        // Final: tip = 4b; 3a reversed; 3b + 4b connected.
        assert_eq!(chain.get_height(), BlockHeight::new(4));
        assert_eq!(chain.nullifier_height(&nf_a), None, "3a coinbase nullifier must be reversed");
        assert!(!chain.has_commitment(&c_a), "3a coinbase commitment must be reversed");
        assert_eq!(chain.nullifier_height(&nf_b), Some(BlockHeight::new(3)), "3b coinbase nullifier connected");
        assert!(chain.has_commitment(&c_b), "3b coinbase commitment connected");
        let tip = chain.get_latest_block().expect("tip");
        assert_eq!(
            chain.hash_block_with_cached_vm(&tip).unwrap(),
            chain.hash_block_with_cached_vm(&block_4b).unwrap(),
            "tip must be the extension 4b after the live reorg",
        );

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// A multi-block (depth ≥ 2) reorg: `activate_best_chain` disconnects two
/// canonical blocks and reconnects two competing blocks, leaving chain state
/// identical to a direct-connect of the competing chain.
#[test]
fn test_multi_block_reorg_state_consistency() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await; // genesis + block 2

        // Competing chain [3b, 4b] (juggling).
        let block_3b = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(3), 300, "node1", None).await;
        accept_mined_block(&chain, &block_3b);
        let block_4b = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(4), 400, "node1", None).await;
        chain.disconnect_block(BlockHeight::new(3)).expect("disconnect 3b");

        // Canonical chain [1, 2, 3a, 4a].
        let block_3a = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(3), 500, "node0", None).await;
        accept_mined_block(&chain, &block_3a);
        let block_4a = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(4), 600, "node0", None).await;
        accept_mined_block(&chain, &block_4a);

        let (nf_a3, c_a3) = coinbase_nullifier_and_commitment(&block_3a);
        let (nf_a4, c_a4) = coinbase_nullifier_and_commitment(&block_4a);
        let (nf_b3, c_b3) = coinbase_nullifier_and_commitment(&block_3b);
        let (nf_b4, c_b4) = coinbase_nullifier_and_commitment(&block_4b);

        // Reorg onto [3b, 4b] at fork point 2 (2-block disconnect + reconnect).
        crate::block_acceptor::activate_best_chain(
            &chain, &[block_3b.clone(), block_4b.clone()], BlockHeight::new(2), None,
            None,
        ).expect("activate_best_chain");

        assert_eq!(chain.get_height(), BlockHeight::new(4));
        // Displaced 3a + 4a fully reversed.
        assert_eq!(chain.nullifier_height(&nf_a3), None, "3a nullifier reversed");
        assert!(!chain.has_commitment(&c_a3), "3a commitment reversed");
        assert_eq!(chain.nullifier_height(&nf_a4), None, "4a nullifier reversed");
        assert!(!chain.has_commitment(&c_a4), "4a commitment reversed");
        // Competing 3b + 4b connected.
        assert_eq!(chain.nullifier_height(&nf_b3), Some(BlockHeight::new(3)), "3b nullifier connected");
        assert!(chain.has_commitment(&c_b3), "3b commitment connected");
        assert_eq!(chain.nullifier_height(&nf_b4), Some(BlockHeight::new(4)), "4b nullifier connected");
        assert!(chain.has_commitment(&c_b4), "4b commitment connected");
        let tip = chain.get_latest_block().expect("tip");
        assert_eq!(
            chain.hash_block_with_cached_vm(&tip).unwrap(),
            chain.hash_block_with_cached_vm(&block_4b).unwrap(),
            "tip must be the competing 4b after a depth-2 reorg",
        );

        // OBL-C269: the two cumulative-supply representations must agree after
        // the reconnect. The contracts-tree singleton is what `pow_reward_v1`
        // reads; the supply-chain entry is what the next coinbase declares. The
        // disconnect now reverses the contracts tree inside the same sled
        // transaction as the supply removal, so a reorg cannot leave them torn.
        {
            use dwow_native_token_contract::{
                NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT,
                NATIVE_TOKEN_CONTRACT_INFO_TREE,
            };
            let info_prefix = dwow_sdk::crypto::NATIVE_TOKEN_CONTRACT_ID
                .hash_state_id(NATIVE_TOKEN_CONTRACT_INFO_TREE);
            let mut key = Vec::from(info_prefix.as_slice());
            key.extend_from_slice(NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT);
            let stored = chain
                .store
                .contracts
                .get(key)
                .expect("read contracts singleton")
                .expect("singleton exists after the reorg");
            let entry = chain
                .supply_chain
                .get(BlockHeight::new(4))
                .expect("supply chain entry at the tip");
            let expected = dwow_serial::serialize(&entry.value_commit);
            assert_eq!(
                &stored[..],
                expected.as_slice(),
                "OBL-C269: contracts cumulative singleton must equal the supply-chain tip",
            );
        }

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// A reorg that disconnects canonical blocks and then fails to connect the
/// competing chain must put the canonical blocks back. Before the fix,
/// `activate_best_chain` disconnected first and only logged on a connect
/// failure, leaving the chain truncated — a peer could force that with a chain
/// that is heavier by accumulated work but fails full validation on connect.
#[test]
fn test_failed_reorg_restores_the_disconnected_chain() {
    dwow_native_token_contract::enable_deterministic_zk();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await; // genesis + height 2
        mine_coinbase_block(&chain, &keys_path, BlockHeight::new(3)).await;

        let before_height = chain.get_height();
        assert_eq!(before_height, BlockHeight::new(3));
        let before_tip = chain.tip_hash().expect("canonical tip").1;

        // A candidate at the fork height that passes the reorg executor's
        // assumptions but cannot connect: no transactions, so structure
        // validation refuses it after the canonical blocks are gone.
        let mut invalid = chain.get_block(BlockHeight::new(2)).expect("canonical block 2");
        invalid.transactions.clear();

        let err = crate::block_acceptor::activate_best_chain(
            &chain,
            std::slice::from_ref(&invalid),
            BlockHeight::new(1),
            None,
            None,
        )
        .expect_err("an invalid competing block must fail the reorg");

        assert!(
            err.to_string().contains("canonical chain restored"),
            "the failure must put the disconnected blocks back, got: {err}",
        );
        assert_eq!(chain.get_height(), before_height, "height must be restored");
        assert_eq!(
            chain.tip_hash().expect("restored tip").1,
            before_tip,
            "the canonical tip hash must be unchanged after a failed reorg",
        );

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// OBL-C269: a failure while reversing a block's contracts writes must not remove the
/// supply-chain entry first. The undo record is corrupted so the disconnect cannot decode it;
/// the whole disconnect must abort with both trees untouched. Under the pre-fix shape the
/// supply removal committed before the undo was deserialized, leaving the trees torn.
#[test]
fn test_disconnect_undo_failure_leaves_the_trees_consistent() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        use dwow_native_token_contract::{
            NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT, NATIVE_TOKEN_CONTRACT_INFO_TREE,
        };
        let (chain, keys_path) = build_authority_chain().await; // genesis + block 2
        let height = BlockHeight::new(2);

        let info_prefix = dwow_sdk::crypto::NATIVE_TOKEN_CONTRACT_ID
            .hash_state_id(NATIVE_TOKEN_CONTRACT_INFO_TREE);
        let mut key = Vec::from(info_prefix.as_slice());
        key.extend_from_slice(NATIVE_TOKEN_CONTRACT_CUMULATIVE_VALUE_COMMIT);
        let stored_before = chain
            .store
            .contracts
            .get(key.clone())
            .expect("read the contracts singleton")
            .expect("the singleton exists after genesis");
        assert!(chain.supply_chain.get(height).is_ok(), "supply entry exists before");

        // A corrupt undo record: deserialization must abort the disconnect before any write.
        chain
            .store
            .contracts_undo
            .insert(&height.to_le_bytes(), &b"not-a-valid-undo"[..])
            .expect("plant a corrupt undo record");

        let err = chain
            .disconnect_block(height)
            .expect_err("a corrupt undo record must abort the disconnect");
        assert!(
            chain.supply_chain.get(height).is_ok(),
            "OBL-C269: the supply entry must survive the aborted disconnect ({err})",
        );
        assert_eq!(chain.get_height(), height, "height unchanged after the abort");
        let stored_after = chain
            .store
            .contracts
            .get(key)
            .expect("read the contracts singleton")
            .expect("the singleton still exists");
        assert_eq!(
            &stored_before[..],
            &stored_after[..],
            "OBL-C269: the contracts singleton is unchanged by the aborted disconnect",
        );

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// The sync-loop reorg driver (`reorg_to_heavier_chain`): a syncing node whose
/// pull gets a block building on a competing (heavier) chain fetches that chain
/// from the peer, finds the common ancestor, and reorgs onto it.
#[test]
fn test_sync_path_reorg_to_heavier_chain() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let chain_magic = crate::tests::modules::chain_setup::DRKW_MAGIC;

        // Canonical chain A = [1, 2, 3a].
        let (chain_a, keys_path) = build_authority_chain().await;
        let block_2 = chain_a.get_block(BlockHeight::new(2)).expect("block 2");

        // Competing chain [3b, 4b] (juggling) — built against block 2 first.
        let block_3b = build_mined_coinbase(&chain_a, &keys_path, BlockHeight::new(3), 300, "node1", None).await;
        accept_mined_block(&chain_a, &block_3b); // tip 3b
        let block_4b = build_mined_coinbase(&chain_a, &keys_path, BlockHeight::new(4), 400, "node1", None).await;
        chain_a.disconnect_block(BlockHeight::new(3)).expect("disconnect 3b");

        // Canonical 3a.
        let block_3a = build_mined_coinbase(&chain_a, &keys_path, BlockHeight::new(3), 500, "node0", None).await;
        accept_mined_block(&chain_a, &block_3a); // chain A = [1, 2, 3a]
        let (nf_a, c_a) = coinbase_nullifier_and_commitment(&block_3a);

        // Serve [1, 2, 3b, 4b] from a scratch chain state (no genesis bootstrap).
        let scratch = GenesisHarness::new_without_contracts().expect("scratch harness").chain_state;
        scratch.store.insert_block(BlockHeight::new(1), &chain_a.get_block(BlockHeight::new(1)).expect("block 1")).expect("insert 1");
        scratch.store.insert_block(BlockHeight::new(2), &block_2).expect("insert 2");
        scratch.store.insert_block(BlockHeight::new(3), &block_3b).expect("insert 3b");
        scratch.store.insert_block(BlockHeight::new(4), &block_4b).expect("insert 4b");

        let port = get_free_port();
        let url = Url::parse(&format!("tcp+tls://127.0.0.1:{port}")).unwrap();
        let server = dwow_chain::sync_connection::SyncServer::listen(
            url.clone(), chain_magic, scratch.clone(), None,
        ).await.expect("SyncServer::listen");
        std::thread::spawn(move || {
            let _ = smol::block_on(async move { server.run().await });
        });

        let mut peer = dwow_chain::sync_connection::SyncPeer::dial(
            url, chain_magic, None, Duration::from_secs(5),
        ).await.expect("SyncPeer::dial");

        // Drive the sync-path reorg directly with the extension block 4b.
        let outcome = crate::task::consensus_linear::reorg_to_heavier_chain(
            &chain_a, &block_4b, &mut peer, None,
        ).await;

        assert!(
            matches!(outcome, crate::task::consensus_linear::ReorgOutcome::Applied),
            "competing chain must be adopted",
        );

        // 3a displaced; reorg_to_heavier_chain stops at the competing tip 3b
        // (the caller re-accepts the extension 4b afterward).
        assert_eq!(chain_a.get_height(), BlockHeight::new(3));
        assert_eq!(chain_a.nullifier_height(&nf_a), None, "3a coinbase nullifier reversed");
        assert!(!chain_a.has_commitment(&c_a), "3a coinbase commitment reversed");
        let tip = chain_a.get_latest_block().expect("tip");
        assert_eq!(
            chain_a.hash_block_with_cached_vm(&tip).unwrap(),
            chain_a.hash_block_with_cached_vm(&block_3b).unwrap(),
            "tip must be the competing block 3b after sync-path reorg",
        );

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// The sync-loop reorg driver fetches competing ancestor blocks from a peer
/// outside the relay/pull-sync future-timestamp pre-filters. A future-dated
/// ancestor must be refused before any disconnect; otherwise it enters the
/// consensus timestamp and median windows.
#[test]
fn test_sync_path_reorg_refuses_future_dated_competing_ancestor() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let chain_magic = crate::tests::modules::chain_setup::DRKW_MAGIC;

        // Canonical chain A = [1, 2, 3a].
        let (chain_a, keys_path) = build_authority_chain().await;
        let block_1 = chain_a.get_block(BlockHeight::new(1)).expect("block 1");
        let block_2 = chain_a.get_block(BlockHeight::new(2)).expect("block 2");

        // Build competing [3b, 4b] normally so 4b carries the cumulative-supply
        // coinbase for height 4, then rebuild 3b with an out-of-bound timestamp.
        let mut block_3b = build_mined_coinbase(&chain_a, &keys_path, BlockHeight::new(3), 300, "node1", None).await;
        accept_mined_block(&chain_a, &block_3b); // tip 3b
        let block_4b = build_mined_coinbase(&chain_a, &keys_path, BlockHeight::new(4), 400, "node1", None).await;
        chain_a.disconnect_block(BlockHeight::new(3)).expect("disconnect 3b");

        // Canonical 3a.
        let block_3a = build_mined_coinbase(&chain_a, &keys_path, BlockHeight::new(3), 500, "node0", None).await;
        accept_mined_block(&chain_a, &block_3a); // chain A = [1, 2, 3a]
        let (nf_a, c_a) = coinbase_nullifier_and_commitment(&block_3a);
        let tip_before = chain_a.hash_block_with_cached_vm(&block_3a).expect("hash 3a");

        // The timestamp is part of the PoW header, so re-mine 3b after moving it
        // out of bounds (the target still matches the canonical prefix 1..2).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        block_3b.header.timestamp = dwow_sdk::blockchain::BlockTimestamp::new(
            now + dwow_chain::validation::MAX_FUTURE_SECS + 60,
        );
        mine_block_in_place(&mut block_3b);

        // Serve [1, 2, 3b, 4b] from a scratch chain state (no genesis bootstrap).
        let scratch = GenesisHarness::new_without_contracts().expect("scratch harness").chain_state;
        scratch.store.insert_block(BlockHeight::new(1), &block_1).expect("insert 1");
        scratch.store.insert_block(BlockHeight::new(2), &block_2).expect("insert 2");
        scratch.store.insert_block(BlockHeight::new(3), &block_3b).expect("insert 3b");
        scratch.store.insert_block(BlockHeight::new(4), &block_4b).expect("insert 4b");

        let port = get_free_port();
        let url = Url::parse(&format!("tcp+tls://127.0.0.1:{port}")).unwrap();
        let server = dwow_chain::sync_connection::SyncServer::listen(
            url.clone(), chain_magic, scratch.clone(), None,
        ).await.expect("SyncServer::listen");
        std::thread::spawn(move || {
            let _ = smol::block_on(async move { server.run().await });
        });

        let mut peer = dwow_chain::sync_connection::SyncPeer::dial(
            url, chain_magic, None, Duration::from_secs(5),
        ).await.expect("SyncPeer::dial");

        // Drive the sync-path reorg directly with the extension block 4b.
        let outcome = crate::task::consensus_linear::reorg_to_heavier_chain(
            &chain_a, &block_4b, &mut peer, None,
        ).await;

        assert!(
            matches!(outcome, crate::task::consensus_linear::ReorgOutcome::Failed),
            "a future-dated competing ancestor must be refused",
        );
        assert_eq!(chain_a.get_height(), BlockHeight::new(3), "no disconnect may occur");
        assert_eq!(
            chain_a.nullifier_height(&nf_a),
            Some(BlockHeight::new(3)),
            "3a coinbase nullifier must remain canonical",
        );
        assert!(chain_a.has_commitment(&c_a), "3a coinbase commitment must remain canonical");
        let tip = chain_a.get_latest_block().expect("tip");
        assert_eq!(
            chain_a.hash_block_with_cached_vm(&tip).unwrap(),
            tip_before,
            "canonical tip must stay 3a",
        );

        let _ = std::fs::remove_file(&keys_path);
    });
}

/// The admission boundary applies the future-timestamp policy to every block
/// that enters through `accept_block` / `accept_block_with_mempool`.
#[test]
fn test_admission_boundary_enforces_future_timestamp_bound() {
    dwow_native_token_contract::enable_deterministic_zk();
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(true)
        .try_init();

    smol::block_on(async {
        let (chain, keys_path) = build_authority_chain().await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let max_future = dwow_chain::validation::MAX_FUTURE_SECS;

        // Far beyond the bound is refused before any state change. The margin
        // absorbs the wall-clock advance between reading `now` and acceptance
        // (the bound moves outward as the clock moves); the exact `>` boundary is
        // pinned by validation.rs's predicate test.
        let over = build_mined_coinbase(
            &chain, &keys_path, BlockHeight::new(3), now + max_future + 3600, "node0", None,
        ).await;
        let err = try_accept_mined_block(&chain, &over)
            .expect_err("timestamp far beyond the bound must be refused");
        assert!(
            format!("{err}").contains("future-timestamp policy"),
            "refusal must name the future-timestamp policy: {err}",
        );
        assert_eq!(chain.get_height(), BlockHeight::new(2), "refused block must not enter the chain");

        // A past timestamp is admitted (control).
        let past = build_mined_coinbase(&chain, &keys_path, BlockHeight::new(3), 300, "node0", None).await;
        try_accept_mined_block(&chain, &past).expect("past timestamp must be admitted");
        assert_eq!(chain.get_height(), BlockHeight::new(3));

        // A timestamp at the previously read bound is admitted (the clock only
        // moves the bound outward; `>` is pinned by the predicate test).
        let at_bound = build_mined_coinbase(
            &chain, &keys_path, BlockHeight::new(4), now + max_future, "node0", None,
        ).await;
        try_accept_mined_block(&chain, &at_bound).expect("timestamp at the bound must be admitted");
        assert_eq!(chain.get_height(), BlockHeight::new(4));

        let _ = std::fs::remove_file(&keys_path);
    });
}
