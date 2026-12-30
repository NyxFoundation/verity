#![allow(unsafe_code)]

mod support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::AsyncRead;
use support::{IDENTIFIER, limits, stream};
use verity_snappy_sys::read_framed;

thread_local! {
    static TRACK: Cell<bool> = const { Cell::new(false) };
    static TOTAL: Cell<usize> = const { Cell::new(0) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    static RETAINED: Cell<usize> = const { Cell::new(0) };
}

fn record(size: usize, released: usize) {
    if TRACK.try_with(Cell::get).unwrap_or(false) {
        TOTAL.with(|n| n.set(n.get() + size));
        LARGEST.with(|n| n.set(n.get().max(size)));
        RETAINED.with(|n| n.set(n.get().saturating_sub(released) + size));
    }
}

struct Meter;

unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let result = unsafe { System.alloc(layout) };
        if !result.is_null() {
            record(layout.size(), 0);
        }
        result
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        record(0, layout.size());
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let result = unsafe { System.realloc(pointer, layout, size) };
        if !result.is_null() {
            record(size, layout.size());
        }
        result
    }
}

#[global_allocator]
static ALLOCATOR: Meter = Meter;

struct Stalled<'a>(&'a [u8]);

impl AsyncRead for Stalled<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.0.is_empty() {
            return Poll::Pending;
        }
        let count = output.len().min(self.0.len());
        output[..count].copy_from_slice(&self.0[..count]);
        self.0 = &self.0[count..];
        Poll::Ready(Ok(count))
    }
}

fn pending_allocation(bytes: &[u8], declared: usize) -> (usize, usize, usize, usize) {
    let mut reader = Stalled(bytes);
    let future = read_framed(&mut reader, declared, limits(declared));
    let size = std::mem::size_of_val(&future);
    let mut future = std::pin::pin!(future);
    let mut context = Context::from_waker(futures::task::noop_waker_ref());
    TOTAL.with(|n| n.set(0));
    LARGEST.with(|n| n.set(0));
    RETAINED.with(|n| n.set(0));
    TRACK.with(|n| n.set(true));
    let pending = future.as_mut().poll(&mut context).is_pending();
    TRACK.with(|n| n.set(false));
    assert!(pending);
    (
        TOTAL.with(Cell::get),
        LARGEST.with(Cell::get),
        size,
        RETAINED.with(Cell::get),
    )
}

#[test]
fn should_not_allocate_declared_output_when_peer_stalls_after_identifier() {
    let (total, largest, future_size, retained) = pending_allocation(IDENTIFIER, 10 << 20);
    assert_eq!((total, largest), (0, 0));
    assert_eq!(retained, 0);
    assert!(
        future_size <= 1024,
        "future contains an inline scratch buffer"
    );
    println!("identifier stall: allocated={total}, future_bytes={future_size}");
}

#[test]
fn should_only_allocate_received_frames_when_peer_stalls_before_next_frame() {
    for compressed in [false, true] {
        let bytes = stream(&vec![42; 65536], compressed);
        let (total, largest, _, retained) = pending_allocation(&bytes, 10 << 20);
        assert!(
            retained <= 2 * 76490,
            "allocation depends on the declared section"
        );
        assert!(
            total <= 5 * 76490,
            "body growth exceeds its amortized bound"
        );
        assert!(largest <= 76490, "allocation exceeds one received frame");
    }
}

#[test]
fn should_bound_body_allocation_when_peer_stalls_after_header_or_partial_body() {
    for (kind, length) in [(0, 76490_u32), (1, 65540_u32)] {
        for received in [0, 1024] {
            let mut wire = IDENTIFIER.to_vec();
            wire.push(kind);
            wire.extend_from_slice(&length.to_le_bytes()[..3]);
            wire.resize(wire.len() + received, 0);
            let (total, largest, _, retained) = pending_allocation(&wire, 136192);
            println!(
                "body stall: kind={kind}, sent={received}, allocated={total}, retained={retained}"
            );
            assert!(
                largest <= 8192 && retained <= 8192,
                "header allocated the whole frame"
            );
        }
    }
}

#[test]
fn should_record_retained_output_when_peer_stalls_after_two_compressible_frames() {
    let bytes = stream(&vec![0; 2 * 65536], true);
    let (total, largest, _, retained) = pending_allocation(&bytes, 136192);
    println!(
        "compressed-prefix stall: wire_bytes={}, allocated={total}, retained={retained}, largest={largest}",
        bytes.len()
    );
    assert!((2 * 65536..=2 * 65536 + 8192).contains(&retained));
    assert_eq!(largest, 2 * 65536);
    assert!(bytes.len() < 6400);
}
