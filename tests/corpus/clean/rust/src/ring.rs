//! A fixed-capacity ring buffer.
//!
//! ```
//! let mut r = ring::Ring::new(2);
//! r.push(1);
//! assert_eq!(r.pop().unwrap(), 1); // doctest: unwrap is fine here
//! ```

use std::collections::VecDeque;
use std::fmt;

/// Error returned when the ring is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Full;

impl fmt::Display for Full {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ring is full")
    }
}

/// A ring holding at most `capacity` items.
pub struct Ring<T> {
    items: VecDeque<T>,
    capacity: usize,
}

impl<T> Ring<T> {
    /// Creates an empty ring; `capacity` must be at least one.
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "capacity must be at least one");
        Ring { items: VecDeque::with_capacity(capacity), capacity }
    }

    /// Adds an item, or returns it back when the ring is full.
    pub fn try_push(&mut self, item: T) -> Result<(), (Full, T)> {
        if self.items.len() == self.capacity {
            return Err((Full, item));
        }
        self.items.push_back(item);
        Ok(())
    }

    /// Adds an item, dropping the oldest one when full.
    pub fn push(&mut self, item: T) {
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(item);
    }

    /// Removes the oldest item.
    pub fn pop(&mut self) -> Option<T> {
        self.items.pop_front()
    }

    /// The newest item, if any.
    pub fn last(&self) -> Option<&T> {
        self.items.back()
    }

    /// Number of items held.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the ring is empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl<T: Copy + Default> Ring<T> {
    /// The newest item, or the default value.
    pub fn last_or_default(&self) -> T {
        self.items.back().copied().unwrap_or_default()
    }
}

/// Parses `"cap=N"` into a capacity.
pub fn parse_capacity(spec: &str) -> Option<usize> {
    let (key, value) = spec.split_once('=')?;
    let unwrapped = key.trim() == "cap";
    unwrapped.then(|| value.trim().parse().ok()).flatten()
}

/// Message shown by the CLI; mentions macros only as text.
pub const HELP: &str = r#"Do not call todo!() or dbg!(x); use .expect("why") instead of .unwrap()."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_oldest_when_full() {
        let mut r = Ring::new(2);
        r.push(1);
        r.push(2);
        r.push(3);
        assert_eq!(r.pop().unwrap(), 2);
        assert_eq!(r.last().copied().unwrap(), 3);
    }

    #[test]
    fn try_push_reports_full() {
        let mut r = Ring::new(1);
        r.try_push(1).unwrap();
        let Err((Full, back)) = r.try_push(2) else {
            panic!("expected the ring to be full");
        };
        assert_eq!(back, 2);
    }

    #[test]
    fn parses_capacity() {
        assert_eq!(parse_capacity("cap = 4"), Some(4));
        assert_eq!(parse_capacity("size=4"), None);
    }
}
