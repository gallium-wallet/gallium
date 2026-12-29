//! An allocator that wipes every block it frees.
//!
//! Code that knows it holds a secret wipes it itself (`Zeroizing`,
//! `gallium_core::secrets`). Libraries do not: decoding a saved key, or a
//! text field, leaves copies in freed blocks, readable until the block is
//! used again. With [`Wiping`] as a process's global allocator nothing
//! allocated by Rust code outlives its release. Not covered: the stack,
//! what C code and the OS's own libraries allocate, and secrets still in
//! use.

use std::alloc::{GlobalAlloc, Layout, System};

/// `A` (the system's allocator), with every block zeroed before `A` gets
/// it back.
#[derive(Debug, Default)]
pub struct Wiping<A = System>(A);

impl Wiping {
    pub const fn new() -> Wiping {
        Wiping(System)
    }
}

// SAFETY: allocation is `A`'s own; `dealloc` only writes inside the block
// it was given. `realloc` is the trait's: a new block, a copy, then
// `dealloc` of the old one. `A::realloc` may not be used: it can move the
// block and free the old one unwiped, or cut its end off.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `A`'s.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `A`'s.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller gives up a block of `layout.size()` bytes
        // that `A` allocated, so all of it may be written and nothing
        // reads it any more. The empty `asm!` may read any memory as far
        // as the compiler knows, so it cannot leave the writes out.
        unsafe {
            ptr.write_bytes(0, layout.size());
            std::arch::asm!("/* {0} */", in(reg) ptr, options(nostack, preserves_flags, readonly));
            self.0.dealloc(ptr, layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Looks at each block as it comes back: how many, and how many of
    /// their bytes were not zero.
    #[derive(Default)]
    struct Looking {
        freed: Cell<usize>,
        left: Cell<usize>,
    }

    // SAFETY: the system's allocator; a block is read before it is freed.
    unsafe impl GlobalAlloc for Looking {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: as called.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the test wrote the whole block and still owns it.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            self.freed.set(self.freed.get() + 1);
            self.left
                .set(self.left.get() + block.iter().filter(|b| **b != 0).count());
            // SAFETY: as called.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[test]
    fn freed_and_moved_blocks_are_wiped() {
        let a = Wiping(Looking::default());
        for (size, align) in [(1, 1), (33, 1), (64, 64), (100_000, 16)] {
            let l = Layout::from_size_align(size, align).unwrap();
            // SAFETY: sizes are not zero; each block is used within its
            // size and freed once, with its own layout.
            unsafe {
                let p = a.alloc(l);
                assert!(!p.is_null());
                p.write_bytes(0xa5, size);
                // Grown, then cut: the old block goes back each time.
                let p = a.realloc(p, l, size * 2);
                assert!((0..size).all(|i| *p.add(i) == 0xa5));
                p.write_bytes(0xa5, size * 2);
                let l2 = Layout::from_size_align(size * 2, align).unwrap();
                let p = a.realloc(p, l2, size);
                assert!((0..size).all(|i| *p.add(i) == 0xa5));
                a.dealloc(p, l);
            }
        }
        assert_eq!((a.0.freed.get(), a.0.left.get()), (12, 0));
    }
}
