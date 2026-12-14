use super::*;

#[test]
fn a_held_lock_is_waited_for_only_until_the_deadline() {
    let m = Mutex::new(1);
    let held = m.lock().unwrap();
    assert!(lock_until(&m, Duration::from_millis(20)).is_none());
    drop(held);
    assert_eq!(*lock_until(&m, Duration::from_millis(20)).unwrap(), 1);
}

#[test]
fn a_poisoned_lock_is_taken_over() {
    let m = std::sync::Arc::new(Mutex::new(7));
    let m2 = std::sync::Arc::clone(&m);
    let _ = std::thread::spawn(move || {
        let _g = m2.lock().unwrap();
        panic!("poison");
    })
    .join();
    assert_eq!(*lock_until(&m, Duration::from_millis(20)).unwrap(), 7);
}

#[test]
fn simulators_have_independent_hid_locks() {
    let pool = NativeHidPool::new();
    let a = SimUdid::parse("550e8400-e29b-41d4-a716-446655440001").unwrap();
    let b = SimUdid::parse("550e8400-e29b-41d4-a716-446655440002").unwrap();
    let shard_a = pool.shard(&a);
    let _busy_a = shard_a.lock().unwrap();
    // A gesture holding simulator A's connection does not block simulator B.
    let shard_b = pool.shard(&b);
    assert!(lock_until(&shard_b, Duration::from_millis(20)).is_some());
    // The same simulator's shard is shared, so its gestures stay ordered.
    assert!(std::sync::Arc::ptr_eq(&shard_a, &pool.shard(&a)));
    assert!(lock_until(&pool.shard(&a), Duration::from_millis(20)).is_none());
    // Pool bookkeeping does not wait on a busy shard.
    assert_eq!(pool.warm_count(), 1);
    assert!(!pool.invalidate_if_stale(&a));
}
