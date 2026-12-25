use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

/// The capacity that a buffer may always have, even if the pool is exhausted, so that every
/// connection makes progress. Linux gives the same guarantee with the first value of `tcp_rmem`
/// and `tcp_wmem`.
pub(super) const MIN_CAPACITY: usize = 4096;

/// A memory budget that the buffers of many sockets share, like `tcp_mem` in Linux.
///
/// Clones refer to the same budget.
#[derive(Debug, Clone)]
pub struct MemoryPool(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    budget: usize,
    used: AtomicUsize,
}

impl MemoryPool {
    /// Create a pool with a budget in octets.
    pub fn new(budget: usize) -> MemoryPool {
        MemoryPool(Arc::new(Shared {
            budget,
            used: AtomicUsize::new(0),
        }))
    }

    /// Return the budget.
    pub fn budget(&self) -> usize {
        self.0.budget
    }

    /// Return the total capacity of the buffers that use the pool.
    ///
    /// It can be larger than the budget, because each buffer may always have 4096 octets.
    pub fn used(&self) -> usize {
        self.0.used.load(Ordering::Relaxed)
    }

    /// Whether three quarters of the budget are in use.
    pub(super) fn under_pressure(&self) -> bool {
        self.used() >= self.budget() / 4 * 3
    }
}

/// The part of a pool that belongs to one buffer. It goes back to the pool on drop.
#[derive(Debug)]
pub(super) struct Charge {
    pool: MemoryPool,
    octets: usize,
}

impl Charge {
    pub fn new(pool: MemoryPool) -> Charge {
        Charge { pool, octets: 0 }
    }

    pub fn pool(&self) -> &MemoryPool {
        &self.pool
    }

    /// Whether [`resize`](Self::resize) to a larger size would succeed.
    pub fn can_resize(&self, octets: usize) -> bool {
        octets <= MIN_CAPACITY || self.pool.used() + (octets - self.octets) <= self.pool.budget()
    }

    /// Change the size. This fails if the budget does not allow the increase.
    pub fn resize(&mut self, octets: usize) -> bool {
        let used = &self.pool.0.used;
        if octets <= self.octets {
            used.fetch_sub(self.octets - octets, Ordering::Relaxed);
        } else {
            let increase = octets - self.octets;
            let before = used.fetch_add(increase, Ordering::Relaxed);
            if octets > MIN_CAPACITY && before + increase > self.pool.0.budget {
                used.fetch_sub(increase, Ordering::Relaxed);
                return false;
            }
        }
        self.octets = octets;
        true
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.resize(0);
    }
}
