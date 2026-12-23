//! Fixed-memory logarithmic latency histogram with zero allocations on the hot path.
//!
//! Covers `[0, 10_000_000]` microseconds (up to 10 seconds) using 0.25 us base ticks
//! and 32 sub-buckets per power-of-two octave (`<= 3.125%` worst-case relative error,
//! exact 0.25 us resolution below 16 us).

/// Base quantization unit in microseconds (0.25 us).
const TICK_US: f64 = 0.25;
/// Number of sub-bucket bits per power-of-two octave (`2^5 = 32` sub-buckets).
const SUB_BITS: u32 = 5;
const SUB_BUCKETS: usize = 1 << SUB_BITS;
/// Linear buckets covering `0..64` ticks (`0.0..16.0` us at exact 0.25 us resolution).
const LINEAR_BUCKETS: usize = SUB_BUCKETS * 2;
/// Number of logarithmic octaves above `64` ticks (up to `2^26` ticks = 16.77 s).
const OCTAVES: usize = 20;
/// Total fixed bucket count (`64 + 20 * 32 = 704`, 5632 bytes per histogram).
pub const HISTOGRAM_BUCKETS: usize = LINEAR_BUCKETS + OCTAVES * SUB_BUCKETS;

/// Human-readable latency bucket summary exposed in [`crate::TraceSnapshot`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct HistogramBucket {
    pub label: String,
    pub lower_us: f64,
    pub upper_us: Option<f64>,
    pub count: u64,
}

/// Fixed-size HDR-style logarithmic histogram for microsecond latency samples.
#[derive(Debug, Clone)]
pub struct LatencyHistogram {
    buckets: [u64; HISTOGRAM_BUCKETS],
    count: u64,
    min_us: f64,
    max_us: f64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Creates an empty histogram.
    pub const fn new() -> Self {
        Self {
            buckets: [0u64; HISTOGRAM_BUCKETS],
            count: 0,
            min_us: f64::INFINITY,
            max_us: 0.0,
        }
    }

    /// Resets all counters without reallocating.
    pub fn clear(&mut self) {
        self.buckets.fill(0);
        self.count = 0;
        self.min_us = f64::INFINITY;
        self.max_us = 0.0;
    }

    /// Number of recorded samples.
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// Records a single finite non-negative microsecond sample in O(1) with zero allocations.
    #[inline]
    pub fn record(&mut self, duration_us: f64) {
        if !duration_us.is_finite() || duration_us < 0.0 {
            return;
        }
        let idx = value_to_bucket(duration_us);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.count = self.count.saturating_add(1);
        if duration_us < self.min_us {
            self.min_us = duration_us;
        }
        if duration_us > self.max_us {
            self.max_us = duration_us;
        }
    }

    /// Returns the estimated percentile for `q` in `[0.0, 1.0]` (e.g. `0.50`, `0.95`, `0.99`, `0.999`).
    ///
    /// Returns `0.0` when empty. Single-sample histograms return the exact observed value.
    pub fn percentile(&self, q: f64) -> f64 {
        if self.count == 0 {
            return 0.0;
        }
        let clamped_q = q.clamp(0.0, 1.0);
        if self.count == 1 || clamped_q >= 1.0 {
            return self.max_us;
        }
        if clamped_q <= 0.0 {
            return self.min_us;
        }

        let target = ((self.count as f64) * clamped_q).ceil().max(1.0) as u64;
        let mut cumulative = 0u64;
        for (idx, &bucket_count) in self.buckets.iter().enumerate() {
            if bucket_count == 0 {
                continue;
            }
            cumulative = cumulative.saturating_add(bucket_count);
            if cumulative >= target {
                let est = bucket_midpoint_us(idx);
                return est.clamp(self.min_us, self.max_us);
            }
        }
        self.max_us
    }

    /// Aggregates samples into 1-2-5-10 aligned display bands (so 500 us and 1 ms fall on boundaries).
    pub fn summary_buckets(&self) -> Vec<HistogramBucket> {
        const BANDS: &[(&str, f64, Option<f64>)] = &[
            ("< 5 us", 0.0, Some(5.0)),
            ("5 - 10 us", 5.0, Some(10.0)),
            ("10 - 20 us", 10.0, Some(20.0)),
            ("20 - 50 us", 20.0, Some(50.0)),
            ("50 - 100 us", 50.0, Some(100.0)),
            ("100 - 200 us", 100.0, Some(200.0)),
            ("200 - 500 us", 200.0, Some(500.0)),
            ("500 - 1000 us", 500.0, Some(1000.0)),
            ("1 - 2 ms", 1000.0, Some(2000.0)),
            ("2 - 5 ms", 2000.0, Some(5000.0)),
            ("5 - 10 ms", 5000.0, Some(10_000.0)),
            (">= 10 ms", 10_000.0, None),
        ];

        let mut counts = [0u64; BANDS.len()];
        for (idx, &bucket_count) in self.buckets.iter().enumerate() {
            if bucket_count == 0 {
                continue;
            }
            let mid = bucket_midpoint_us(idx);
            let band_idx = BANDS
                .iter()
                .position(|&(_, _, upper)| upper.is_none_or(|hi| mid < hi))
                .unwrap_or(BANDS.len() - 1);
            counts[band_idx] = counts[band_idx].saturating_add(bucket_count);
        }

        BANDS
            .iter()
            .zip(counts)
            .map(|(&(label, lower_us, upper_us), count)| HistogramBucket {
                label: label.to_string(),
                lower_us,
                upper_us,
                count,
            })
            .collect()
    }
}

#[inline]
fn value_to_bucket(duration_us: f64) -> usize {
    let ticks = (duration_us / TICK_US).round() as u64;
    if ticks < LINEAR_BUCKETS as u64 {
        return ticks as usize;
    }
    let msb = 63 - ticks.leading_zeros();
    let octave = (msb - (SUB_BITS + 1)) as usize;
    if octave >= OCTAVES {
        return HISTOGRAM_BUCKETS - 1;
    }
    let shift = msb - SUB_BITS;
    let sub = ((ticks >> shift) as usize) & (SUB_BUCKETS - 1);
    LINEAR_BUCKETS + octave * SUB_BUCKETS + sub
}

#[inline]
fn bucket_midpoint_us(idx: usize) -> f64 {
    if idx < LINEAR_BUCKETS {
        return (idx as f64) * TICK_US;
    }
    let rel = idx - LINEAR_BUCKETS;
    let octave = rel / SUB_BUCKETS;
    let sub = rel % SUB_BUCKETS;
    let shift = (octave as u32) + 1;
    let lo = ((SUB_BUCKETS + sub) as u64) << shift;
    let width = 1u64 << shift;
    let mid_ticks = (lo as f64) + ((width - 1) as f64) * 0.5;
    mid_ticks * TICK_US
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_single_sample_percentiles() {
        let mut hist = LatencyHistogram::new();
        assert_eq!(hist.count(), 0);
        assert_eq!(hist.percentile(0.5), 0.0);
        assert_eq!(hist.percentile(0.99), 0.0);

        hist.record(123.45);
        assert_eq!(hist.count(), 1);
        assert_eq!(hist.percentile(0.5), 123.45);
        assert_eq!(hist.percentile(0.999), 123.45);
    }

    #[test]
    fn percentiles_track_known_distribution_within_tolerance() {
        let mut hist = LatencyHistogram::new();
        // 1000 samples: 1.0, 2.0, ..., 1000.0 us
        for i in 1..=1000 {
            hist.record(i as f64);
        }
        assert_eq!(hist.count(), 1000);

        let p50 = hist.percentile(0.50);
        let p95 = hist.percentile(0.95);
        let p99 = hist.percentile(0.99);
        let p999 = hist.percentile(0.999);

        assert!((p50 - 500.0).abs() / 500.0 < 0.035, "p50={p50}");
        assert!((p95 - 950.0).abs() / 950.0 < 0.035, "p95={p95}");
        assert!((p99 - 990.0).abs() / 990.0 < 0.035, "p99={p99}");
        assert!((p999 - 999.0).abs() / 999.0 < 0.035, "p999={p999}");
        assert!(p50 <= p95 && p95 <= p99 && p99 <= p999);
    }

    #[test]
    fn high_range_and_clear_work_cleanly() {
        let mut hist = LatencyHistogram::new();
        hist.record(0.0);
        hist.record(12.5);
        hist.record(8_500_000.0);
        hist.record(f64::NAN);
        hist.record(-5.0);

        assert_eq!(hist.count(), 3);
        let bands = hist.summary_buckets();
        assert_eq!(bands.iter().map(|b| b.count).sum::<u64>(), 3);
        assert_eq!(bands[0].count, 1); // < 5 us (0.0)
        assert_eq!(bands[2].count, 1); // 10 - 20 us (12.5)
        assert_eq!(bands[11].count, 1); // >= 10 ms (8.5 s)

        hist.clear();
        assert_eq!(hist.count(), 0);
        assert_eq!(hist.percentile(0.99), 0.0);
    }
}
