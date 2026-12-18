//! Jittered exponential backoff.

use std::time::{Duration, Instant};

pub struct Backoff {
    base: Duration,
    max_exp: u32,
    attempts: u32,
    last_failure: Option<Instant>,
    reset_after: Duration,
}

impl Backoff {
    /// `base` is the first retry bound / 2 (connection: 1s, supervisor: 10s);
    /// `max_exp` is the retries cap (`--retries`, default 5 → 32 s bound for base=1 s).
    pub fn new(base: Duration, max_exp: u32) -> Backoff {
        Backoff { base, max_exp: max_exp.max(1), attempts: 0, last_failure: None, reset_after: base * (1 << max_exp.max(1)) * 2 }
    }

    /// Upper bound of the next wait (without jitter).
    pub fn bound(&self) -> Duration {
        self.base * (1u32 << (self.attempts + 1).min(self.max_exp))
    }

    /// Next wait: uniformly jittered within `[bound/2, bound]`.
    pub fn next_wait(&mut self) -> Duration {
        let now = Instant::now();
        if self.last_failure.is_some_and(|t| now.duration_since(t) > self.reset_after) {
            self.attempts = 0;
        }
        self.last_failure = Some(now);
        let bound = self.bound();
        self.attempts = self.attempts.saturating_add(1).min(self.max_exp);
        let half = bound / 2;
        half + Duration::from_secs_f64(half.as_secs_f64() * rand::random::<f64>())
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
        self.last_failure = None;
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_and_caps() {
        let mut b = Backoff::new(Duration::from_secs(1), 5);
        let mut bounds = vec![];
        for _ in 0..8 {
            bounds.push(b.bound().as_secs());
            let w = b.next_wait();
            assert!(w <= *bounds.last().map(|x| Box::new(Duration::from_secs(*x))).unwrap());
            assert!(w >= Duration::from_secs(*bounds.last().unwrap()) / 2);
        }
        assert_eq!(bounds, vec![2, 4, 8, 16, 32, 32, 32, 32]);
        b.reset();
        assert_eq!(b.bound().as_secs(), 2);
    }

    #[test]
    fn supervisor_scale() {
        let b = Backoff::new(Duration::from_secs(10), 5);
        assert_eq!(b.bound().as_secs(), 20);
    }
}
