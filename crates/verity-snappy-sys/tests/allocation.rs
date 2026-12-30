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
}

fn record(size: usize) {
    if TRACK.try_with(Cell::get).unwrap_or(false) {
        TOTAL.with(|n| n.set(n.get() + size));
        LARGEST.with(|n| n.set(n.get().max(size)));
    }
}

struct Meter;

unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let result = unsafe { System.alloc(layout) };
        if !result.is_null() {
            record(layout.size());
        }
        result
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let result = unsafe { System.realloc(pointer, layout, size) };
        if !result.is_null() {
            record(size);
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

fn pending_allocation(bytes: &[u8]) -> (usize, usize, usize) {
    let mut reader = Stalled(bytes);
    let future = read_framed(&mut reader, 10 << 20, limits(10 << 20));
    let size = std::mem::size_of_val(&future);
    let mut future = std::pin::pin!(future);
    let mut context = Context::from_waker(futures::task::noop_waker_ref());
    TOTAL.with(|n| n.set(0));
    LARGEST.with(|n| n.set(0));
    TRACK.with(|n| n.set(true));
    let pending = future.as_mut().poll(&mut context).is_pending();
    TRACK.with(|n| n.set(false));
    assert!(pending);
    (TOTAL.with(Cell::get), LARGEST.with(Cell::get), size)
}

#[test]
fn should_not_allocate_declared_output_when_peer_stalls_after_identifier() {
    let (total, largest, future_size) = pending_allocation(IDENTIFIER);
    assert_eq!((total, largest), (0, 0));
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
        let (total, largest, _) = pending_allocation(&bytes);
        assert!(
            total <= 2 * 76490,
            "allocation depends on the declared section"
        );
        assert!(largest <= 76490, "allocation exceeds one received frame");
    }
}
