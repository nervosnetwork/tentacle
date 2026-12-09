use crate::channel::{QuickSinkExt, mpsc};
use futures::executor::block_on;
use futures::future::FutureExt;
use futures::stream::StreamExt;
use futures_test::task::{new_count_waker, noop_context};
use std::sync::Arc;
use std::task::{Context, Poll};

#[test]
fn send_recv() {
    let (tx, rx) = mpsc::channel::<i32>(16);
    tx.try_send(2).unwrap();
    tx.try_quick_send(1).unwrap();
    tx.try_send(3).unwrap();
    tx.try_send(4).unwrap();
    tx.try_quick_send(6).unwrap();
    tx.try_send(5).unwrap();

    drop(tx);
    let v: Vec<_> = block_on(rx.map(|item| item.1).collect());
    assert_eq!(v, vec![1, 6, 2, 3, 4, 5]);
}

#[test]
fn send_recv_unbound() {
    let (tx, rx) = mpsc::unbounded::<i32>();
    tx.unbounded_send(2).unwrap();
    tx.unbounded_quick_send(1).unwrap();
    tx.unbounded_send(3).unwrap();
    tx.unbounded_send(4).unwrap();
    tx.unbounded_quick_send(6).unwrap();
    tx.unbounded_send(5).unwrap();

    drop(tx);
    let v: Vec<_> = block_on(rx.map(|item| item.1).collect());
    assert_eq!(v, vec![1, 6, 2, 3, 4, 5]);
}

#[test]
fn high_priority_not_blocked_by_normal_saturation() {
    let (tx, mut rx) = mpsc::channel::<i32>(2);
    let tx_clone = tx.clone();

    // Saturate the normal lane until `tx` is parked (`buffer` + 1 guaranteed slot).
    tx.try_send(10).unwrap();
    tx.try_send(11).unwrap();
    tx.try_send(12).unwrap();
    assert!(tx.try_send(13).unwrap_err().is_full());
    assert!(tx.poll_ready(&mut noop_context()).is_pending());

    // High-priority sends must still succeed on both the parked sender and a clone.
    tx.try_quick_send(1).unwrap();
    tx_clone.try_quick_send(2).unwrap();
    block_on(tx.async_quick_send(3)).unwrap();

    // High-priority lane remains independently bounded by `buffer`.
    assert!(tx.try_quick_send(4).unwrap_err().is_full());
    let (waker, wakes) = new_count_waker();
    let mut cx = Context::from_waker(&waker);
    {
        let mut pending_quick = Box::pin(tx.async_quick_send(4));
        assert!(pending_quick.as_mut().poll(&mut cx).is_pending());

        // Receiver drains high-priority messages first and unparks the quick sender.
        assert_eq!(block_on(rx.next()), Some((mpsc::Priority::High, 1)));
        assert_eq!(wakes.get(), 1);
        assert_eq!(pending_quick.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    }

    drop(tx);
    drop(tx_clone);
    let rest: Vec<_> = block_on(rx.collect());
    assert_eq!(
        rest,
        vec![
            (mpsc::Priority::High, 2),
            (mpsc::Priority::High, 3),
            (mpsc::Priority::High, 4),
            (mpsc::Priority::Normal, 10),
            (mpsc::Priority::Normal, 11),
            (mpsc::Priority::Normal, 12),
        ]
    );
}

#[test]
fn quick_sink_not_blocked_by_normal_saturation() {
    let (mut tx, mut rx) = mpsc::channel::<i32>(1);

    // Fill normal lane until `tx` is parked.
    tx.try_send(100).unwrap();
    tx.try_send(101).unwrap();
    assert!(tx.try_send(102).unwrap_err().is_full());

    // `QuickSinkExt::quick_send` must use the high-priority lane readiness check.
    {
        let mut fut = tx.quick_send(1);
        assert_eq!(fut.poll_unpin(&mut noop_context()), Poll::Ready(Ok(())));
    }

    assert_eq!(block_on(rx.next()), Some((mpsc::Priority::High, 1)));
    assert_eq!(block_on(rx.next()), Some((mpsc::Priority::Normal, 100)));
    assert_eq!(block_on(rx.next()), Some((mpsc::Priority::Normal, 101)));
}

#[test]
fn drop_receiver_drains_high_and_normal_queues() {
    let normal_ref = Arc::new(1);
    let quick_ref = Arc::new(2);
    let normal_weak = Arc::downgrade(&normal_ref);
    let quick_weak = Arc::downgrade(&quick_ref);

    let (tx, rx) = mpsc::channel(2);
    tx.try_send(normal_ref).unwrap();
    tx.try_quick_send(quick_ref).unwrap();

    assert!(normal_weak.upgrade().is_some());
    assert!(quick_weak.upgrade().is_some());

    drop(rx);

    assert!(tx.is_closed());
    assert!(normal_weak.upgrade().is_none());
    assert!(quick_weak.upgrade().is_none());
    assert!(
        tx.try_quick_send(Arc::new(3))
            .unwrap_err()
            .is_disconnected()
    );
}
