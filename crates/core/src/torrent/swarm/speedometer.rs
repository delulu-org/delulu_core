use std::time::{Duration, Instant};

/// 5-second moving-average bandwidth meter.
#[derive(Debug, Clone)]
pub struct Speedometer {
    samples: Vec<(Instant, usize)>,
    window: Duration,
}

impl Speedometer {
    pub fn new(window_secs: u64) -> Self {
        Self {
            samples: Vec::with_capacity(32),
            window: Duration::from_secs(window_secs.max(1)),
        }
    }

    pub fn add(&mut self, bytes: usize) {
        let now = Instant::now();
        self.samples.push((now, bytes));
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        self.samples.retain(|(time, _)| *time >= cutoff);
    }

    /// Returns current bandwidth in bytes per second.
    pub fn speed(&mut self) -> usize {
        let now = Instant::now();
        self.prune(now);

        if self.samples.is_empty() {
            return 0;
        }

        let total_bytes: usize = self.samples.iter().map(|(_, b)| *b).sum();
        let oldest = self.samples.first().unwrap().0;
        let elapsed = now.duration_since(oldest).as_secs_f64();

        if elapsed < 0.25 {
            (total_bytes as f64 / 0.25) as usize
        } else {
            (total_bytes as f64 / elapsed.min(self.window.as_secs_f64())) as usize
        }
    }
}

impl Default for Speedometer {
    fn default() -> Self {
        Self::new(5)
    }
}
