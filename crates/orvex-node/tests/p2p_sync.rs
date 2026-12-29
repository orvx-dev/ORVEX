use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use orvex_crypto::public_key_from_secret;
use orvex_genesis::GENESIS_TIMESTAMP;
use orvex_node::block_store::BlockStore;
use orvex_node::p2p_loop::{P2pConfig, P2pNode};
use orvex_node::runtime::NodeRuntime;
use orvex_primitives::NetworkId;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn test_directory(name: &str) -> PathBuf {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "orvex-p2p-{name}-{}-{id}",
        std::process::id()
    ))
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[test]
fn two_regtest_nodes_sync_blocks_and_wallet_balances() {
    let node1_dir = test_directory("node1");
    let node2_dir = test_directory("node2");

    if node1_dir.exists() {
        fs::remove_dir_all(&node1_dir).unwrap();
    }
    if node2_dir.exists() {
        fs::remove_dir_all(&node2_dir).unwrap();
    }

    let wallet_a_secret = [2u8; 32];
    let wallet_b_secret = [3u8; 32];
    let wallet_a_public_key = public_key_from_secret(wallet_a_secret).unwrap();
    let wallet_b_public_key = public_key_from_secret(wallet_b_secret).unwrap();

    let mut runtime1 = NodeRuntime::start_network(
        &node1_dir,
        NetworkId::Regtest,
        u64::from(GENESIS_TIMESTAMP),
    )
    .unwrap();

    for height in 1..=101u32 {
        let timestamp = GENESIS_TIMESTAMP.saturating_add(height);
        let current_time = u64::from(timestamp);

        runtime1
            .build_mine_and_process_block(
                timestamp,
                current_time,
                wallet_a_public_key.to_vec(),
                1_000_000,
            )
            .unwrap();
    }

    let amount = 12_345_678;
    let fee = 10_000;
    let transaction = runtime1
        .build_signed_transaction(wallet_a_secret, &wallet_b_public_key, amount, fee)
        .unwrap();
    runtime1.submit_transaction(transaction).unwrap();

    let payment_timestamp = GENESIS_TIMESTAMP.saturating_add(102);
    let payment_time = u64::from(payment_timestamp);
    runtime1
        .build_mine_and_process_block(
            payment_timestamp,
            payment_time,
            wallet_a_public_key.to_vec(),
            1_000_000,
        )
        .unwrap();

    let expected_height = runtime1.height();
    assert_eq!(expected_height, 102);
    let expected_tip_hash = runtime1
        .headers()
        .header_at(expected_height)
        .unwrap()
        .hash();
    let expected_balance_a = runtime1.balance_for_pubkey(&wallet_a_public_key);
    let expected_balance_b = runtime1.balance_for_pubkey(&wallet_b_public_key);
    assert_eq!(expected_balance_b.total, amount);

    let node1_config = P2pConfig::new(NetworkId::Regtest, &node1_dir)
        .with_listen("127.0.0.1:0".parse().unwrap());
    let mut node1 = P2pNode::from_runtime(&node1_config, runtime1).unwrap();
    let node1_address = node1.local_address().unwrap();

    let shutdown1 = Arc::new(AtomicBool::new(false));
    let shutdown1_thread = Arc::clone(&shutdown1);
    let node1_handle = thread::spawn(move || {
        node1.run_until(&shutdown1_thread).unwrap();
        node1
    });

    let node2_config = P2pConfig::new(NetworkId::Regtest, &node2_dir)
        .with_listen("127.0.0.1:0".parse().unwrap())
        .with_connect(vec![node1_address]);
    let mut node2 = P2pNode::bind(&node2_config, unix_time()).unwrap();

    let shutdown2 = Arc::new(AtomicBool::new(false));
    let shutdown2_thread = Arc::clone(&shutdown2);
    let node2_handle = thread::spawn(move || {
        node2.run_until(&shutdown2_thread).unwrap();
        node2
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut synced = false;

    while Instant::now() < deadline {
        if let Ok(store) = BlockStore::new(&node2_dir)
            && let Ok(heights) = store.stored_heights()
            && heights.last() == Some(&expected_height)
        {
            synced = true;
            break;
        }

        thread::sleep(Duration::from_millis(20));
    }

    if !synced {
        let heights = BlockStore::new(&node2_dir)
            .and_then(|store| store.stored_heights())
            .unwrap_or_default();

        shutdown2.store(true, Ordering::Relaxed);
        shutdown1.store(true, Ordering::Relaxed);
        let _ = node2_handle.join();
        let _ = node1_handle.join();
        panic!(
            "node 2 did not sync to height {expected_height}; disk heights ended at {:?}",
            heights.last()
        );
    }

    // Give the final follow-up headers round a moment to settle before shutdown.
    thread::sleep(Duration::from_millis(100));

    shutdown2.store(true, Ordering::Relaxed);
    shutdown1.store(true, Ordering::Relaxed);

    let node2 = node2_handle.join().unwrap();
    let _node1 = node1_handle.join().unwrap();

    let runtime2 = node2.runtime();
    assert_eq!(runtime2.height(), expected_height);
    assert_eq!(
        runtime2.headers().header_at(runtime2.height()).unwrap().hash(),
        expected_tip_hash
    );
    assert_eq!(
        runtime2.balance_for_pubkey(&wallet_a_public_key),
        expected_balance_a
    );
    assert_eq!(
        runtime2.balance_for_pubkey(&wallet_b_public_key),
        expected_balance_b
    );
    assert_eq!(
        runtime2.balance_for_pubkey(&wallet_b_public_key).total,
        amount
    );
    assert_eq!(runtime2.mempool_len(), 0);

    drop(node2);
    fs::remove_dir_all(&node1_dir).unwrap();
    fs::remove_dir_all(&node2_dir).unwrap();
}
