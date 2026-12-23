//! Real-time Windows ETW kernel tracer for DPC and ISR latency.
//!
//! Pure decoding, module table parsing, logarithmic percentile histograms, aggregation,
//! and driver catalog lookups compile and pass tests on all platforms. Live kernel tracing
//! requires Windows with administrator privileges.

pub mod catalog;
pub mod etw;
pub mod histogram;
pub mod modules;

pub use catalog::{lookup_driver, DriverCatalogEntry, DriverCategory, DRIVER_CATALOG};
pub use etw::{
    decode_perfinfo_event, query_session_integrity, stop_session_by_name, DecodedPerfEvent,
    EtwIntegrity, PerfEventKind, DEFAULT_SESSION_GUID_U128, DEFAULT_SESSION_NAME,
    MAX_VALID_DURATION_US, OPCODE_DPC, OPCODE_ISR, OPCODE_ISR_MSI, OPCODE_THREADED_DPC,
    OPCODE_TIMER_DPC, PERFINFO_GUID_U128,
};
pub use histogram::{HistogramBucket, LatencyHistogram, HISTOGRAM_BUCKETS};
pub use modules::{KernelModule, KernelModuleTable, MAX_FALLBACK_MODULE_SPAN};

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Threshold in microseconds separating `Clean` from `Watch`.
pub const WATCH_THRESHOLD_US: f64 = 500.0;
/// Threshold in microseconds separating `Watch` from `High`.
pub const HIGH_THRESHOLD_US: f64 = 1000.0;
/// Default trace duration in seconds.
pub const DEFAULT_DURATION_SECS: u32 = 30;
/// Rolling timeline window (in 1-second buckets) used in continuous mode (`duration = None`).
pub const CONTINUOUS_TIMELINE_WINDOW_SECS: usize = 300;
/// Maximum number of recent latency spikes retained in [`TraceSnapshot::recent_spikes`].
pub const MAX_RECENT_SPIKES: usize = 512;
/// Default early-abort delay when raw `PerfInfo` events fail to decode.
pub const DECODE_FAILURE_ABORT_SECS: f64 = 2.0;
/// Minimum raw `PerfInfo` events required before triggering a decode-mismatch abort.
pub const DECODE_FAILURE_MIN_RAW_EVENTS: u64 = 10;
/// Default early-abort delay when no decoded DPC/ISR events are received.
pub const NO_DATA_ABORT_SECS: f64 = 4.0;

/// Configuration for a bounded or continuous [`DpcTracer`] ETW session.
#[derive(Debug, Clone, PartialEq)]
pub struct TraceConfig {
    /// ETW System Logger session name.
    pub session_name: String,
    /// Wnode GUID identifying the session (distinct from `SystemTraceControlGuid`).
    pub session_guid: u128,
    /// Optional maximum trace duration (`None` = continuous until stopped manually).
    pub duration: Option<Duration>,
    /// ETW buffer size in KiB.
    pub buffer_size_kb: u32,
    /// Minimum number of ETW buffers.
    pub min_buffers: u32,
    /// Maximum number of ETW buffers.
    pub max_buffers: u32,
    /// Real-time buffer flush timer in seconds.
    pub flush_timer_secs: u32,
    /// Minimum interval between snapshot publications.
    pub publish_interval: Duration,
    /// Threshold in microseconds above which spikes are recorded and the callback fires.
    pub spike_threshold_us: f64,
    /// Early-abort threshold when raw events arrive without decoding.
    pub decode_failure_abort: Duration,
    /// Minimum raw `PerfInfo` events required for a decode-mismatch abort.
    pub decode_failure_min_raw_events: u64,
    /// Early-abort threshold when zero decoded events arrive.
    pub no_data_abort: Duration,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            session_name: DEFAULT_SESSION_NAME.to_string(),
            session_guid: DEFAULT_SESSION_GUID_U128,
            duration: Some(Duration::from_secs(DEFAULT_DURATION_SECS as u64)),
            buffer_size_kb: 64,
            min_buffers: 8,
            max_buffers: 64,
            flush_timer_secs: 1,
            publish_interval: Duration::from_millis(250),
            spike_threshold_us: WATCH_THRESHOLD_US,
            decode_failure_abort: Duration::from_secs_f64(DECODE_FAILURE_ABORT_SECS),
            decode_failure_min_raw_events: DECODE_FAILURE_MIN_RAW_EVENTS,
            no_data_abort: Duration::from_secs_f64(NO_DATA_ABORT_SECS),
        }
    }
}

impl TraceConfig {
    /// Validates configuration invariants before starting an ETW session.
    pub fn validate(&self) -> Result<(), DpcError> {
        if self.session_name.trim().is_empty() || self.session_name.contains('\0') {
            return Err(DpcError::InvalidConfig(
                "session_name must be non-empty and contain no NUL bytes",
            ));
        }
        if let Some(dur) = self.duration {
            if dur.is_zero() {
                return Err(DpcError::InvalidConfig(
                    "duration must be greater than zero when bounded",
                ));
            }
        }
        if self.buffer_size_kb == 0 || self.min_buffers == 0 || self.max_buffers < self.min_buffers
        {
            return Err(DpcError::InvalidConfig("invalid ETW buffer configuration"));
        }
        if !self.spike_threshold_us.is_finite() || self.spike_threshold_us < 0.0 {
            return Err(DpcError::InvalidConfig(
                "spike_threshold_us must be finite and non-negative",
            ));
        }
        Ok(())
    }
}

/// Reason a live trace aborted before its configured deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub enum HealthAbortReason {
    DecodeMismatch,
    NoEventsReceived,
}

impl std::fmt::Display for HealthAbortReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DecodeMismatch => {
                f.write_str("ETW PerfInfo events received but could not be decoded")
            }
            Self::NoEventsReceived => {
                f.write_str("no kernel DPC/ISR events received after trace start")
            }
        }
    }
}

/// Errors produced by [`DpcTracer`].
#[derive(Debug, thiserror::Error)]
pub enum DpcError {
    #[error("ETW DPC/ISR tracing is only supported on Windows")]
    UnsupportedPlatform,
    #[error("invalid trace configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("administrator privileges required to start kernel ETW trace (code {code})")]
    AccessDenied { code: u32 },
    #[error("all Windows ETW system logger slots are in use (code {code})")]
    SystemLoggerSlotsExhausted { code: u32 },
    #[error("failed to start ETW session (WIN32_ERROR {code})")]
    SessionStartFailed { code: u32 },
    #[error("failed to open real-time ETW trace (WIN32_ERROR {code})")]
    TraceOpenFailed { code: u32 },
    #[error("ETW ProcessTrace failed (WIN32_ERROR {code})")]
    ProcessTraceFailed { code: u32 },
    #[error("QPC clock unavailable: {0}")]
    QpcUnavailable(String),
    #[error("failed to spawn ETW thread: {0}")]
    ThreadSpawn(#[from] std::io::Error),
    #[error("timed out waiting for ETW session startup")]
    StartupTimeout,
    #[error("trace aborted early: {0}")]
    HealthAbort(HealthAbortReason),
}

/// Overall latency verdict derived from peak DPC/ISR duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub enum TraceVerdict {
    #[default]
    Pending,
    Clean,
    Watch,
    High,
}

/// Individual latency spike captured during a trace.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct SpikeRecord {
    pub elapsed_secs: f64,
    pub driver_name: String,
    pub kind: PerfEventKind,
    pub duration_us: f64,
    pub cpu: Option<u16>,
}

/// Aggregated DPC and ISR latency statistics for a single driver.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct DriverStats {
    pub driver_name: String,
    pub category: String,
    pub label: String,
    pub note: String,
    pub dpc_count: u64,
    pub isr_count: u64,
    pub max_dpc_us: f64,
    pub avg_dpc_us: f64,
    pub p50_dpc_us: f64,
    pub p95_dpc_us: f64,
    pub p99_dpc_us: f64,
    pub p999_dpc_us: f64,
    pub max_isr_us: f64,
    pub avg_isr_us: f64,
    pub p50_isr_us: f64,
    pub p95_isr_us: f64,
    pub p99_isr_us: f64,
    pub p999_isr_us: f64,
    pub dpc_over_500us: u64,
    pub dpc_over_1000us: u64,
    pub isr_over_500us: u64,
    pub isr_over_1000us: u64,
    pub dpc_exec_us: f64,
    pub isr_exec_us: f64,
    pub total_exec_us: f64,
    pub dpc_histogram: Vec<HistogramBucket>,
    pub isr_histogram: Vec<HistogramBucket>,
}

/// Snapshot of a running or completed DPC/ISR trace.
#[derive(Debug, Clone, Default, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct TraceSnapshot {
    pub running: bool,
    pub elapsed_secs: f64,
    pub duration_secs: Option<u32>,
    pub total_dpc_events: u64,
    pub total_isr_events: u64,
    pub highest_dpc_us: f64,
    pub highest_isr_us: f64,
    pub p50_dpc_us: f64,
    pub p95_dpc_us: f64,
    pub p99_dpc_us: f64,
    pub p999_dpc_us: f64,
    pub p50_isr_us: f64,
    pub p95_isr_us: f64,
    pub p99_isr_us: f64,
    pub p999_isr_us: f64,
    pub over_500us_count: u64,
    pub over_1000us_count: u64,
    pub total_spikes_recorded: u64,
    pub verdict: TraceVerdict,
    pub integrity: EtwIntegrity,
    pub top_culprit: Option<DriverStats>,
    pub drivers: Vec<DriverStats>,
    pub timeline_max_us: Vec<f64>,
    pub timeline_dpc_max_us: Vec<f64>,
    pub timeline_isr_max_us: Vec<f64>,
    pub dpc_histogram: Vec<HistogramBucket>,
    pub isr_histogram: Vec<HistogramBucket>,
    pub recent_spikes: Vec<SpikeRecord>,
    pub error: Option<String>,
}

/// Evaluates whether an active trace should abort early using the default thresholds.
pub fn evaluate_trace_health(
    elapsed_secs: f64,
    raw_perfinfo_events: u64,
    decoded_events: u64,
) -> Option<HealthAbortReason> {
    evaluate_trace_health_with(
        elapsed_secs,
        raw_perfinfo_events,
        decoded_events,
        DECODE_FAILURE_ABORT_SECS,
        DECODE_FAILURE_MIN_RAW_EVENTS,
        NO_DATA_ABORT_SECS,
    )
}

/// Evaluates whether an active trace should abort early with explicit thresholds.
pub fn evaluate_trace_health_with(
    elapsed_secs: f64,
    raw_perfinfo_events: u64,
    decoded_events: u64,
    decode_failure_abort_secs: f64,
    decode_failure_min_raw_events: u64,
    no_data_abort_secs: f64,
) -> Option<HealthAbortReason> {
    if decoded_events > 0 {
        return None;
    }
    if elapsed_secs >= decode_failure_abort_secs
        && raw_perfinfo_events >= decode_failure_min_raw_events
    {
        return Some(HealthAbortReason::DecodeMismatch);
    }
    if elapsed_secs >= no_data_abort_secs {
        return Some(HealthAbortReason::NoEventsReceived);
    }
    None
}

/// Classifies overall latency health from event counts and peak execution times.
pub fn classify_verdict(
    total_dpc_events: u64,
    total_isr_events: u64,
    highest_dpc_us: f64,
    highest_isr_us: f64,
) -> TraceVerdict {
    if total_dpc_events == 0 && total_isr_events == 0 {
        return TraceVerdict::Pending;
    }
    let peak = highest_dpc_us.max(highest_isr_us);
    if peak >= HIGH_THRESHOLD_US {
        TraceVerdict::High
    } else if peak >= WATCH_THRESHOLD_US {
        TraceVerdict::Watch
    } else {
        TraceVerdict::Clean
    }
}

#[derive(Debug, Clone, Default)]
struct DriverAccumulator {
    dpc_count: u64,
    isr_count: u64,
    max_dpc_us: f64,
    dpc_exec_us: f64,
    max_isr_us: f64,
    isr_exec_us: f64,
    dpc_over_500us: u64,
    dpc_over_1000us: u64,
    isr_over_500us: u64,
    isr_over_1000us: u64,
    total_exec_us: f64,
    dpc_histogram: LatencyHistogram,
    isr_histogram: LatencyHistogram,
}

#[derive(Debug, Clone, Copy, Default)]
struct TimelineBucket {
    dpc_max_us: f64,
    isr_max_us: f64,
}

/// Deterministic aggregator for decoded DPC and ISR latency samples.
#[derive(Debug, Clone)]
pub struct DpcAggregator {
    duration_secs: Option<u32>,
    spike_threshold_us: f64,
    total_dpc_events: u64,
    total_isr_events: u64,
    highest_dpc_us: f64,
    highest_isr_us: f64,
    over_500us_count: u64,
    over_1000us_count: u64,
    total_spikes_recorded: u64,
    global_dpc_histogram: LatencyHistogram,
    global_isr_histogram: LatencyHistogram,
    drivers: HashMap<String, DriverAccumulator>,
    timeline_start_sec: usize,
    timeline: VecDeque<TimelineBucket>,
    recent_spikes: VecDeque<SpikeRecord>,
}

impl DpcAggregator {
    /// Creates a new aggregator for a bounded (`Some(secs)`) or continuous (`None`) trace.
    pub fn new(duration_secs: Option<u32>) -> Self {
        Self::with_spike_threshold(duration_secs, WATCH_THRESHOLD_US)
    }

    /// Creates a new bounded aggregator sized for `duration_secs` (minimum 1 s).
    pub fn bounded(duration_secs: u32) -> Self {
        Self::new(Some(duration_secs.max(1)))
    }

    /// Creates a new continuous aggregator with a rolling 1-second timeline window.
    pub fn continuous() -> Self {
        Self::new(None)
    }

    /// Creates a new aggregator recording spikes at or above `spike_threshold_us`.
    pub fn with_spike_threshold(duration_secs: Option<u32>, spike_threshold_us: f64) -> Self {
        let normalized_duration = duration_secs.map(|d| d.max(1));
        let initial_cap = normalized_duration
            .map(|d| (d as usize).min(3600))
            .unwrap_or(CONTINUOUS_TIMELINE_WINDOW_SECS);
        let threshold = if spike_threshold_us.is_finite() && spike_threshold_us >= 0.0 {
            spike_threshold_us
        } else {
            WATCH_THRESHOLD_US
        };
        Self {
            duration_secs: normalized_duration,
            spike_threshold_us: threshold,
            total_dpc_events: 0,
            total_isr_events: 0,
            highest_dpc_us: 0.0,
            highest_isr_us: 0.0,
            over_500us_count: 0,
            over_1000us_count: 0,
            total_spikes_recorded: 0,
            global_dpc_histogram: LatencyHistogram::new(),
            global_isr_histogram: LatencyHistogram::new(),
            drivers: HashMap::new(),
            timeline_start_sec: 0,
            timeline: VecDeque::with_capacity(initial_cap),
            recent_spikes: VecDeque::with_capacity(MAX_RECENT_SPIKES),
        }
    }

    /// Clears all accumulated statistics without changing configuration.
    pub fn reset(&mut self) {
        self.total_dpc_events = 0;
        self.total_isr_events = 0;
        self.highest_dpc_us = 0.0;
        self.highest_isr_us = 0.0;
        self.over_500us_count = 0;
        self.over_1000us_count = 0;
        self.total_spikes_recorded = 0;
        self.global_dpc_histogram.clear();
        self.global_isr_histogram.clear();
        self.drivers.clear();
        self.timeline_start_sec = 0;
        self.timeline.clear();
        self.recent_spikes.clear();
    }

    /// Total DPC events recorded.
    pub fn total_dpc_events(&self) -> u64 {
        self.total_dpc_events
    }

    /// Total ISR events recorded.
    pub fn total_isr_events(&self) -> u64 {
        self.total_isr_events
    }

    /// Records a single DPC or ISR sample into per-driver stats, percentile histograms,
    /// 1-second peak buckets, and the bounded recent-spike log.
    pub fn record(
        &mut self,
        driver_name: Option<&str>,
        kind: PerfEventKind,
        duration_us: f64,
        elapsed_secs: f64,
    ) {
        self.record_with_cpu(driver_name, kind, duration_us, elapsed_secs, None);
    }

    /// Records a single DPC or ISR sample along with the originating logical processor index.
    pub fn record_with_cpu(
        &mut self,
        driver_name: Option<&str>,
        kind: PerfEventKind,
        duration_us: f64,
        elapsed_secs: f64,
        cpu: Option<u16>,
    ) {
        if !duration_us.is_finite() || duration_us < 0.0 {
            return;
        }

        let (resolved_key, entry) = Self::driver_entry_mut(&mut self.drivers, driver_name);
        entry.total_exec_us += duration_us;

        match kind {
            PerfEventKind::Dpc => {
                self.total_dpc_events += 1;
                if duration_us > self.highest_dpc_us {
                    self.highest_dpc_us = duration_us;
                }
                self.global_dpc_histogram.record(duration_us);
                entry.dpc_count += 1;
                entry.dpc_exec_us += duration_us;
                entry.dpc_histogram.record(duration_us);
                if duration_us > entry.max_dpc_us {
                    entry.max_dpc_us = duration_us;
                }
                if duration_us >= WATCH_THRESHOLD_US {
                    entry.dpc_over_500us += 1;
                }
                if duration_us >= HIGH_THRESHOLD_US {
                    entry.dpc_over_1000us += 1;
                }
            }
            PerfEventKind::Isr => {
                self.total_isr_events += 1;
                if duration_us > self.highest_isr_us {
                    self.highest_isr_us = duration_us;
                }
                self.global_isr_histogram.record(duration_us);
                entry.isr_count += 1;
                entry.isr_exec_us += duration_us;
                entry.isr_histogram.record(duration_us);
                if duration_us > entry.max_isr_us {
                    entry.max_isr_us = duration_us;
                }
                if duration_us >= WATCH_THRESHOLD_US {
                    entry.isr_over_500us += 1;
                }
                if duration_us >= HIGH_THRESHOLD_US {
                    entry.isr_over_1000us += 1;
                }
            }
        }

        if duration_us >= WATCH_THRESHOLD_US {
            self.over_500us_count += 1;
        }
        if duration_us >= HIGH_THRESHOLD_US {
            self.over_1000us_count += 1;
        }

        if duration_us >= self.spike_threshold_us {
            self.total_spikes_recorded = self.total_spikes_recorded.saturating_add(1);
            if self.recent_spikes.len() >= MAX_RECENT_SPIKES {
                self.recent_spikes.pop_front();
            }
            self.recent_spikes.push_back(SpikeRecord {
                elapsed_secs: round2(elapsed_secs.max(0.0)),
                driver_name: resolved_key.to_string(),
                kind,
                duration_us: round2(duration_us),
                cpu,
            });
        }

        self.record_timeline_bucket(elapsed_secs, kind, duration_us);
    }

    fn record_timeline_bucket(&mut self, elapsed_secs: f64, kind: PerfEventKind, duration_us: f64) {
        let sec = elapsed_secs.max(0.0).floor() as usize;
        let bucket = match self.duration_secs {
            Some(bounded) => {
                let max_buckets = (bounded as usize).max(1);
                let bucket_idx = sec.min(max_buckets - 1);
                if self.timeline.len() <= bucket_idx {
                    self.timeline
                        .resize(bucket_idx + 1, TimelineBucket::default());
                }
                &mut self.timeline[bucket_idx]
            }
            None => {
                if sec < self.timeline_start_sec {
                    return;
                }
                let mut rel = sec - self.timeline_start_sec;
                if rel >= CONTINUOUS_TIMELINE_WINDOW_SECS {
                    let advance = rel + 1 - CONTINUOUS_TIMELINE_WINDOW_SECS;
                    if advance >= self.timeline.len() {
                        self.timeline.clear();
                    } else {
                        for _ in 0..advance {
                            self.timeline.pop_front();
                        }
                    }
                    self.timeline_start_sec = self.timeline_start_sec.saturating_add(advance);
                    rel = sec - self.timeline_start_sec;
                }
                if self.timeline.len() <= rel {
                    self.timeline.resize(rel + 1, TimelineBucket::default());
                }
                &mut self.timeline[rel]
            }
        };
        match kind {
            PerfEventKind::Dpc => {
                if duration_us > bucket.dpc_max_us {
                    bucket.dpc_max_us = duration_us;
                }
            }
            PerfEventKind::Isr => {
                if duration_us > bucket.isr_max_us {
                    bucket.isr_max_us = duration_us;
                }
            }
        }
    }

    fn driver_entry_mut<'a>(
        drivers: &'a mut HashMap<String, DriverAccumulator>,
        driver_name: Option<&str>,
    ) -> (&'a str, &'a mut DriverAccumulator) {
        let base = driver_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|raw| {
                let b = raw.rsplit(['\\', '/']).next().unwrap_or(raw).trim();
                (!b.is_empty()).then_some(b)
            });
        let Some(basename) = base else {
            if !drivers.contains_key("unknown") {
                drivers.insert("unknown".to_string(), DriverAccumulator::default());
            }
            let (k, v) = drivers
                .get_key_value("unknown")
                .map(|(k, _)| k.as_str() as *const str)
                .map(|k_ptr| {
                    let v = drivers.get_mut("unknown").expect("key was just inserted");
                    // SAFETY: `HashMap` is not rehashed or mutated while `k_ptr` and `v` live.
                    (unsafe { &*k_ptr }, v)
                })
                .expect("key was just inserted");
            return (k, v);
        };
        if basename.is_ascii() && basename.len() <= 128 {
            let mut stack = [0u8; 128];
            for (dst, &src) in stack.iter_mut().zip(basename.as_bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            // SAFETY: every byte is ASCII, therefore valid UTF-8.
            let key_str = unsafe { std::str::from_utf8_unchecked(&stack[..basename.len()]) };
            if !drivers.contains_key(key_str) {
                drivers.insert(key_str.to_string(), DriverAccumulator::default());
            }
            let k_ptr = drivers
                .get_key_value(key_str)
                .expect("key was just inserted")
                .0
                .as_str() as *const str;
            let v = drivers.get_mut(key_str).expect("key was just inserted");
            // SAFETY: `HashMap` is not rehashed or mutated while `k_ptr` and `v` live.
            return (unsafe { &*k_ptr }, v);
        }
        let key = basename.to_ascii_lowercase();
        if !drivers.contains_key(&key) {
            drivers.insert(key.clone(), DriverAccumulator::default());
        }
        let k_ptr = drivers
            .get_key_value(&key)
            .expect("key was just inserted")
            .0
            .as_str() as *const str;
        let v = drivers.get_mut(&key).expect("key was just inserted");
        // SAFETY: `HashMap` is not rehashed or mutated while `k_ptr` and `v` live.
        (unsafe { &*k_ptr }, v)
    }

    /// Computes the current [`TraceVerdict`].
    pub fn verdict(&self) -> TraceVerdict {
        classify_verdict(
            self.total_dpc_events,
            self.total_isr_events,
            self.highest_dpc_us,
            self.highest_isr_us,
        )
    }

    /// Builds a [`TraceSnapshot`] with drivers ranked by peak DPC/ISR duration descending.
    pub fn snapshot(
        &self,
        running: bool,
        elapsed_secs: f64,
        error: Option<String>,
    ) -> TraceSnapshot {
        let mut drivers: Vec<DriverStats> = self
            .drivers
            .iter()
            .map(|(name, acc)| build_driver_stat(name, acc))
            .collect();

        drivers.sort_by(|a, b| {
            let peak_a = a.max_dpc_us.max(a.max_isr_us);
            let peak_b = b.max_dpc_us.max(b.max_isr_us);
            peak_b
                .total_cmp(&peak_a)
                .then_with(|| b.total_exec_us.total_cmp(&a.total_exec_us))
                .then_with(|| a.driver_name.cmp(&b.driver_name))
        });

        let top_culprit = drivers.first().cloned();
        let timeline_max_us = self
            .timeline
            .iter()
            .map(|b| round2(b.dpc_max_us.max(b.isr_max_us)))
            .collect();
        let timeline_dpc_max_us = self.timeline.iter().map(|b| round2(b.dpc_max_us)).collect();
        let timeline_isr_max_us = self.timeline.iter().map(|b| round2(b.isr_max_us)).collect();
        let clamped_elapsed = match self.duration_secs {
            Some(dur) => elapsed_secs.clamp(0.0, dur as f64),
            None => elapsed_secs.max(0.0),
        };

        TraceSnapshot {
            running,
            elapsed_secs: round2(clamped_elapsed),
            duration_secs: self.duration_secs,
            total_dpc_events: self.total_dpc_events,
            total_isr_events: self.total_isr_events,
            highest_dpc_us: round2(self.highest_dpc_us),
            highest_isr_us: round2(self.highest_isr_us),
            p50_dpc_us: round2(self.global_dpc_histogram.percentile(0.50)),
            p95_dpc_us: round2(self.global_dpc_histogram.percentile(0.95)),
            p99_dpc_us: round2(self.global_dpc_histogram.percentile(0.99)),
            p999_dpc_us: round2(self.global_dpc_histogram.percentile(0.999)),
            p50_isr_us: round2(self.global_isr_histogram.percentile(0.50)),
            p95_isr_us: round2(self.global_isr_histogram.percentile(0.95)),
            p99_isr_us: round2(self.global_isr_histogram.percentile(0.99)),
            p999_isr_us: round2(self.global_isr_histogram.percentile(0.999)),
            over_500us_count: self.over_500us_count,
            over_1000us_count: self.over_1000us_count,
            total_spikes_recorded: self.total_spikes_recorded,
            verdict: self.verdict(),
            integrity: EtwIntegrity::default(),
            top_culprit,
            drivers,
            timeline_max_us,
            timeline_dpc_max_us,
            timeline_isr_max_us,
            dpc_histogram: self.global_dpc_histogram.summary_buckets(),
            isr_histogram: self.global_isr_histogram.summary_buckets(),
            recent_spikes: self.recent_spikes.iter().cloned().collect(),
            error,
        }
    }
}

fn build_driver_stat(driver_name: &str, acc: &DriverAccumulator) -> DriverStats {
    let avg_dpc_us = if acc.dpc_count == 0 {
        0.0
    } else {
        round2(acc.dpc_exec_us / acc.dpc_count as f64)
    };
    let avg_isr_us = if acc.isr_count == 0 {
        0.0
    } else {
        round2(acc.isr_exec_us / acc.isr_count as f64)
    };
    let p50_dpc_us = round2(acc.dpc_histogram.percentile(0.50));
    let p95_dpc_us = round2(acc.dpc_histogram.percentile(0.95));
    let p99_dpc_us = round2(acc.dpc_histogram.percentile(0.99));
    let p999_dpc_us = round2(acc.dpc_histogram.percentile(0.999));
    let p50_isr_us = round2(acc.isr_histogram.percentile(0.50));
    let p95_isr_us = round2(acc.isr_histogram.percentile(0.95));
    let p99_isr_us = round2(acc.isr_histogram.percentile(0.99));
    let p999_isr_us = round2(acc.isr_histogram.percentile(0.999));
    let dpc_histogram = acc.dpc_histogram.summary_buckets();
    let isr_histogram = acc.isr_histogram.summary_buckets();

    let (resolved_name, category, label, note) =
        if let Some(entry) = catalog::lookup_driver(driver_name) {
            (
                entry.driver_name.to_string(),
                entry.category.as_str().to_string(),
                entry.label.to_string(),
                entry.note.to_string(),
            )
        } else if driver_name == "unknown" {
            (
                "unknown".to_string(),
                DriverCategory::System.as_str().to_string(),
                "Unresolved kernel routine".to_string(),
                "Kernel address did not map to a loaded module during the trace.".to_string(),
            )
        } else {
            (
                driver_name.to_string(),
                DriverCategory::System.as_str().to_string(),
                format!("Kernel driver ({driver_name})"),
                "Unlisted system or third-party kernel driver.".to_string(),
            )
        };

    DriverStats {
        driver_name: resolved_name,
        category,
        label,
        note,
        dpc_count: acc.dpc_count,
        isr_count: acc.isr_count,
        max_dpc_us: round2(acc.max_dpc_us),
        avg_dpc_us,
        p50_dpc_us,
        p95_dpc_us,
        p99_dpc_us,
        p999_dpc_us,
        max_isr_us: round2(acc.max_isr_us),
        avg_isr_us,
        p50_isr_us,
        p95_isr_us,
        p99_isr_us,
        p999_isr_us,
        dpc_over_500us: acc.dpc_over_500us,
        dpc_over_1000us: acc.dpc_over_1000us,
        isr_over_500us: acc.isr_over_500us,
        isr_over_1000us: acc.isr_over_1000us,
        dpc_exec_us: round2(acc.dpc_exec_us),
        isr_exec_us: round2(acc.isr_exec_us),
        total_exec_us: round2(acc.total_exec_us),
        dpc_histogram,
        isr_histogram,
    }
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

pub(crate) type SpikeCallback = Box<dyn FnMut(Option<&str>, PerfEventKind, f64) + Send>;

/// Handle to a running Windows ETW DPC/ISR trace session.
///
/// Dropping the handle stops the ETW session, joins consumer and supervisor threads,
/// and releases all trace resources.
pub struct DpcTracer {
    config: TraceConfig,
    stop_requested: Arc<AtomicBool>,
    reset_generation: Arc<AtomicU64>,
    snapshot: Arc<Mutex<TraceSnapshot>>,
    final_error: Arc<Mutex<Option<DpcError>>>,
    supervisor_thread: Option<JoinHandle<()>>,
}

impl DpcTracer {
    /// Starts a bounded or continuous ETW kernel trace using `config`.
    pub fn start(config: TraceConfig) -> Result<Self, DpcError> {
        Self::start_inner(config, None)
    }

    /// Starts an ETW kernel trace and invokes `on_spike` for every event
    /// whose duration meets or exceeds `config.spike_threshold_us`.
    pub fn start_with_spike_callback<F>(config: TraceConfig, on_spike: F) -> Result<Self, DpcError>
    where
        F: FnMut(Option<&str>, PerfEventKind, f64) + Send + 'static,
    {
        Self::start_inner(config, Some(Box::new(on_spike)))
    }

    fn start_inner(config: TraceConfig, on_spike: Option<SpikeCallback>) -> Result<Self, DpcError> {
        config.validate()?;

        #[cfg(not(target_os = "windows"))]
        {
            let _ = on_spike;
            Err(DpcError::UnsupportedPlatform)
        }

        #[cfg(target_os = "windows")]
        {
            Self::start_windows(config, on_spike)
        }
    }

    #[cfg(target_os = "windows")]
    fn start_windows(
        config: TraceConfig,
        on_spike: Option<SpikeCallback>,
    ) -> Result<Self, DpcError> {
        use std::sync::mpsc;

        let duration_secs = config
            .duration
            .map(|d| d.as_secs_f64().ceil().max(1.0) as u32);
        let stop_requested = Arc::new(AtomicBool::new(false));
        let reset_generation = Arc::new(AtomicU64::new(0));
        let snapshot = Arc::new(Mutex::new(TraceSnapshot {
            running: true,
            elapsed_secs: 0.0,
            duration_secs,
            verdict: TraceVerdict::Pending,
            ..TraceSnapshot::default()
        }));
        let final_error = Arc::new(Mutex::new(None));

        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), DpcError>>(1);
        let cfg_clone = config.clone();
        let stop_clone = Arc::clone(&stop_requested);
        let reset_clone = Arc::clone(&reset_generation);
        let snap_clone = Arc::clone(&snapshot);
        let err_clone = Arc::clone(&final_error);

        let supervisor = std::thread::Builder::new()
            .name("etw-dpc-supervisor".to_string())
            .spawn(move || {
                run_supervisor(
                    cfg_clone,
                    duration_secs,
                    stop_clone,
                    reset_clone,
                    snap_clone,
                    err_clone,
                    on_spike,
                    ready_tx,
                );
            })?;

        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(Self {
                config,
                stop_requested,
                reset_generation,
                snapshot,
                final_error,
                supervisor_thread: Some(supervisor),
            }),
            Ok(Err(err)) => {
                let _ = supervisor.join();
                Err(err)
            }
            Err(_) => {
                stop_requested.store(true, Ordering::SeqCst);
                let _ = etw::stop_session_by_name(&config.session_name);
                let _ = supervisor.join();
                Err(DpcError::StartupTimeout)
            }
        }
    }

    /// Returns the configuration this tracer was started with.
    pub fn config(&self) -> &TraceConfig {
        &self.config
    }

    /// Resets accumulated statistics, histograms, timeline, spikes, and elapsed time
    /// without stopping or restarting the active ETW session.
    pub fn reset_stats(&self) {
        self.reset_generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.snapshot.lock() {
            if guard.running {
                let duration_secs = guard.duration_secs;
                *guard = TraceSnapshot {
                    running: true,
                    elapsed_secs: 0.0,
                    duration_secs,
                    verdict: TraceVerdict::Pending,
                    ..TraceSnapshot::default()
                };
            }
        }
    }

    /// Returns the latest live or completed [`TraceSnapshot`].
    pub fn snapshot(&self) -> TraceSnapshot {
        self.snapshot
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Returns `true` while the trace is actively collecting events.
    pub fn is_running(&self) -> bool {
        self.snapshot
            .lock()
            .map(|guard| guard.running)
            .unwrap_or(false)
    }

    /// Blocks until the trace completes, aborts on health check, or fails,
    /// returning the final [`TraceSnapshot`].
    pub fn wait(mut self) -> Result<TraceSnapshot, DpcError> {
        if let Some(handle) = self.supervisor_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut slot) = self.final_error.lock() {
            if let Some(err) = slot.take() {
                return Err(err);
            }
        }
        Ok(self.snapshot())
    }

    /// Stops the trace immediately and returns the captured [`TraceSnapshot`].
    pub fn stop(mut self) -> TraceSnapshot {
        self.signal_stop();
        if let Some(handle) = self.supervisor_thread.take() {
            let _ = handle.join();
        }
        self.snapshot()
    }

    fn signal_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        let _ = etw::stop_session_by_name(&self.config.session_name);
    }
}

impl Drop for DpcTracer {
    fn drop(&mut self) {
        self.signal_stop();
        if let Some(handle) = self.supervisor_thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
fn run_supervisor(
    config: TraceConfig,
    duration_secs: Option<u32>,
    stop_requested: Arc<AtomicBool>,
    reset_generation: Arc<AtomicU64>,
    snapshot: Arc<Mutex<TraceSnapshot>>,
    final_error: Arc<Mutex<Option<DpcError>>>,
    on_spike: Option<SpikeCallback>,
    ready_tx: std::sync::mpsc::SyncSender<Result<(), DpcError>>,
) {
    use std::time::Instant;

    let qpc_freq = match etw::query_qpc_frequency() {
        Ok(freq) => freq,
        Err(err) => {
            let _ = ready_tx.send(Err(err));
            return;
        }
    };
    let modules = KernelModuleTable::snapshot();
    let _kernel_session = match etw::start_dpc_session(&config) {
        Ok(guard) => guard,
        Err(err) => {
            let _ = ready_tx.send(Err(err));
            return;
        }
    };

    let mut started_at = Instant::now();
    let mut deadline = config.duration.map(|d| started_at + d);
    let integrity_shared = Arc::new(Mutex::new(EtwIntegrity::default()));
    let snap_for_cb = Arc::clone(&snapshot);

    let consumer = match etw::open_and_spawn_consumer(
        &config,
        duration_secs,
        started_at,
        deadline,
        qpc_freq,
        modules,
        Arc::clone(&stop_requested),
        Arc::clone(&reset_generation),
        Arc::clone(&integrity_shared),
        move |next| {
            if let Ok(mut guard) = snap_for_cb.lock() {
                *guard = next;
            }
        },
        on_spike,
    ) {
        Ok(consumer) => consumer,
        Err(err) => {
            let _ = ready_tx.send(Err(err));
            return;
        }
    };

    let _ = ready_tx.send(Ok(()));

    let decode_abort_secs = config.decode_failure_abort.as_secs_f64();
    let no_data_abort_secs = config.no_data_abort.as_secs_f64();
    let mut health_abort: Option<HealthAbortReason> = None;
    let mut seen_reset_gen = 0u64;
    let mut integrity_baseline = EtwIntegrity::default();
    let mut last_integrity_raw = EtwIntegrity::default();
    let mut tick_count: u32 = 0;

    while !stop_requested.load(Ordering::Acquire)
        && !consumer.is_done()
        && deadline.is_none_or(|d| Instant::now() < d)
    {
        std::thread::sleep(Duration::from_millis(100));
        tick_count = tick_count.wrapping_add(1);

        let cur_reset_gen = reset_generation.load(Ordering::Acquire);
        if cur_reset_gen != seen_reset_gen {
            seen_reset_gen = cur_reset_gen;
            started_at = Instant::now();
            deadline = config.duration.map(|d| started_at + d);
            if let Some(raw) = etw::query_session_integrity(&config.session_name) {
                integrity_baseline = raw;
                last_integrity_raw = raw;
            } else {
                integrity_baseline = last_integrity_raw;
            }
            if let Ok(mut guard) = integrity_shared.lock() {
                *guard = EtwIntegrity::default();
            }
        }

        if tick_count.is_multiple_of(5) {
            if let Some(raw) = etw::query_session_integrity(&config.session_name) {
                last_integrity_raw = raw;
                let delta = raw.since(integrity_baseline);
                if let Ok(mut guard) = integrity_shared.lock() {
                    *guard = delta;
                }
                if let Ok(mut guard) = snapshot.lock() {
                    if guard.running {
                        guard.integrity = delta;
                    }
                }
            }
        }

        let elapsed_now = started_at.elapsed().as_secs_f64();
        if let Some(reason) = evaluate_trace_health_with(
            elapsed_now,
            consumer.raw_perfinfo_events(),
            consumer.decoded_events(),
            decode_abort_secs,
            config.decode_failure_min_raw_events,
            no_data_abort_secs,
        ) {
            health_abort = Some(reason);
            break;
        }
        if let Ok(mut guard) = snapshot.lock() {
            if guard.running {
                let clamped = match duration_secs {
                    Some(dur) => elapsed_now.clamp(0.0, dur as f64),
                    None => elapsed_now.max(0.0),
                };
                guard.elapsed_secs = round2(clamped);
            }
        }
    }

    if let Some(raw) = etw::query_session_integrity(&config.session_name) {
        last_integrity_raw = raw;
    }

    stop_requested.store(true, Ordering::SeqCst);
    let (aggregator, stop_integrity, etw_error) = consumer.finish();
    let final_raw_integrity = stop_integrity.unwrap_or(last_integrity_raw);
    let final_integrity = final_raw_integrity.since(integrity_baseline);

    let elapsed_raw = started_at.elapsed().as_secs_f64();
    let elapsed_secs = match duration_secs {
        Some(dur) => elapsed_raw.clamp(0.0, dur as f64),
        None => elapsed_raw.max(0.0),
    };

    let err = etw_error.or_else(|| health_abort.map(DpcError::HealthAbort));
    let err_msg = err.as_ref().map(ToString::to_string);

    let mut final_snap = aggregator.snapshot(false, elapsed_secs, err_msg);
    final_snap.integrity = final_integrity;
    if let Ok(mut guard) = snapshot.lock() {
        *guard = final_snap;
    }
    if let Ok(mut slot) = final_error.lock() {
        *slot = err;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::{parse_rtl_process_modules, RtlProcessModuleInformation};
    use std::collections::HashSet;

    #[test]
    fn default_and_continuous_config_validation() {
        let cfg = TraceConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.session_name, "etw-dpc-tracer");
        assert_ne!(cfg.session_name, "NT Kernel Logger");
        assert_eq!(cfg.duration, Some(Duration::from_secs(30)));

        let continuous = TraceConfig {
            duration: None,
            ..cfg.clone()
        };
        assert!(continuous.validate().is_ok());

        let mut bad = cfg.clone();
        bad.session_name = "bad\0name".to_string();
        assert!(matches!(bad.validate(), Err(DpcError::InvalidConfig(_))));

        let mut zero_dur = cfg;
        zero_dur.duration = Some(Duration::ZERO);
        assert!(matches!(
            zero_dur.validate(),
            Err(DpcError::InvalidConfig(_))
        ));
    }

    #[test]
    fn catalog_entries_are_unique_lowercase_and_expanded() {
        assert!(
            DRIVER_CATALOG.len() >= 100,
            "expected >=100 drivers, found {}",
            DRIVER_CATALOG.len()
        );
        let mut seen = HashSet::new();

        for entry in DRIVER_CATALOG {
            assert_eq!(entry.driver_name, entry.driver_name.to_ascii_lowercase());
            assert!(
                seen.insert(entry.driver_name),
                "duplicate entry: {}",
                entry.driver_name
            );
            assert!(!entry.label.trim().is_empty());
            assert!(!entry.note.trim().is_empty());
        }

        assert_eq!(
            lookup_driver("NVLDDMKM.SYS").map(|e| e.category),
            Some(DriverCategory::Gpu)
        );
        assert_eq!(
            lookup_driver(r"\SystemRoot\System32\drivers\ACPI.sys").map(|e| e.driver_name),
            Some("acpi.sys")
        );
        assert_eq!(
            lookup_driver("vgk.sys").map(|e| e.category),
            Some(DriverCategory::AntiCheat)
        );
        assert_eq!(
            lookup_driver("focusriteusbaudio.sys").map(|e| e.category),
            Some(DriverCategory::Audio)
        );
        assert_eq!(
            lookup_driver("wintun.sys").map(|e| e.category),
            Some(DriverCategory::Network)
        );
        assert!(lookup_driver("nonexistent_driver.sys").is_none());
        assert!(lookup_driver("").is_none());
    }

    #[test]
    fn kernel_module_table_exact_ranges_and_fallback_clamp() {
        let table = KernelModuleTable::from_modules(vec![
            KernelModule {
                base: 0xFFFF_F800_2000_0000,
                size: 0x0010_0000,
                name: "nvlddmkm.sys".to_string(),
                path: r"\SystemRoot\System32\DriverStore\nvlddmkm.sys".to_string(),
            },
            KernelModule {
                base: 0xFFFF_F800_1000_0000,
                size: 0x0008_0000,
                name: "ntoskrnl.exe".to_string(),
                path: r"\SystemRoot\system32\ntoskrnl.exe".to_string(),
            },
        ]);

        assert_eq!(table.resolve(0), None);
        assert_eq!(table.resolve(0xFFFF_F800_0FFF_FFFF), None);
        assert_eq!(table.resolve(0xFFFF_F800_1000_0000), Some("ntoskrnl.exe"));
        assert_eq!(table.resolve(0xFFFF_F800_1007_FFFF), Some("ntoskrnl.exe"));
        assert_eq!(table.resolve(0xFFFF_F800_1008_0000), None);
        assert_eq!(table.resolve(0xFFFF_F800_2000_0000), Some("nvlddmkm.sys"));
        assert_eq!(table.resolve(0xFFFF_F800_200F_FFFF), Some("nvlddmkm.sys"));
        assert_eq!(table.resolve(0xFFFF_F800_2010_0000), None);

        let fallback = KernelModuleTable::from_base_addresses(vec![
            (0xFFFF_F800_0000_0000, "hal.dll".to_string()),
            (0xFFFF_F800_0400_0000, "rtwlanu.sys".to_string()),
        ]);
        assert_eq!(
            fallback.resolve(0xFFFF_F800_0000_0000 + MAX_FALLBACK_MODULE_SPAN - 1),
            Some("hal.dll")
        );
        assert_eq!(
            fallback.resolve(0xFFFF_F800_0000_0000 + MAX_FALLBACK_MODULE_SPAN),
            None
        );
        assert_eq!(
            fallback.resolve(0xFFFF_F800_0400_0000 + 0x1234),
            Some("rtwlanu.sys")
        );
        assert_eq!(
            fallback.resolve(0xFFFF_F800_0400_0000 + MAX_FALLBACK_MODULE_SPAN),
            None
        );
    }

    #[test]
    fn parse_rtl_process_modules_decodes_buffer() {
        let entry_align = std::mem::align_of::<RtlProcessModuleInformation>();
        let entry_size = std::mem::size_of::<RtlProcessModuleInformation>();
        let header_size = entry_align.max(std::mem::size_of::<u32>());
        let mut raw = vec![0u8; header_size + entry_size * 2];
        raw[0..4].copy_from_slice(&2u32.to_ne_bytes());

        // SAFETY: `RtlProcessModuleInformation` is `#[repr(C)]` POD integers/byte array.
        let mut mod0: RtlProcessModuleInformation = unsafe { std::mem::zeroed() };
        mod0.image_base = 0x1000_0000;
        mod0.image_size = 0x2000;
        let path0 = br"\SystemRoot\System32\drivers\dxgkrnl.sys";
        mod0.full_path_name[..path0.len()].copy_from_slice(path0);
        mod0.offset_to_file_name = 29;

        // SAFETY: `RtlProcessModuleInformation` is `#[repr(C)]` POD integers/byte array.
        let mut mod1: RtlProcessModuleInformation = unsafe { std::mem::zeroed() };
        mod1.image_base = 0x2000_0000;
        mod1.image_size = 0x4000;
        let path1 = br"\SystemRoot\System32\drivers\ACPI.sys";
        mod1.full_path_name[..path1.len()].copy_from_slice(path1);
        mod1.offset_to_file_name = 999;

        // SAFETY: `raw` is allocated for `header_size + entry_size * 2` bytes.
        unsafe {
            std::ptr::write_unaligned(
                raw.as_mut_ptr()
                    .add(header_size)
                    .cast::<RtlProcessModuleInformation>(),
                mod0,
            );
            std::ptr::write_unaligned(
                raw.as_mut_ptr()
                    .add(header_size + entry_size)
                    .cast::<RtlProcessModuleInformation>(),
                mod1,
            );
        }

        let table = parse_rtl_process_modules(&raw).expect("valid RTL_PROCESS_MODULES buffer");
        assert_eq!(table.len(), 2);
        assert_eq!(table.resolve(0x1000_0100), Some("dxgkrnl.sys"));
        assert_eq!(table.resolve(0x1000_2000), None);
        assert_eq!(table.resolve(0x2000_3FFF), Some("ACPI.sys"));
    }

    #[test]
    fn decode_perfinfo_event_handles_opcodes_and_guards() {
        let qpc_freq = 10_000_000u64;
        let mut payload = [0u8; 24];
        let initial_time = 1_000_000u64;
        let routine = 0xFFFF_F800_1234_5678u64;
        payload[0..8].copy_from_slice(&initial_time.to_le_bytes());
        payload[8..16].copy_from_slice(&routine.to_le_bytes());

        let isr_msi =
            decode_perfinfo_event(OPCODE_ISR_MSI, initial_time + 8_500, &payload, qpc_freq)
                .expect("opcode 50");
        assert_eq!(isr_msi.kind, PerfEventKind::Isr);
        assert_eq!(isr_msi.routine_addr, routine);
        assert!((isr_msi.duration_us - 850.0).abs() < 1e-6);

        let threaded = decode_perfinfo_event(
            OPCODE_THREADED_DPC,
            initial_time + 2_500,
            &payload,
            qpc_freq,
        )
        .expect("opcode 66");
        assert_eq!(threaded.kind, PerfEventKind::Dpc);
        assert!((threaded.duration_us - 250.0).abs() < 1e-6);

        let isr = decode_perfinfo_event(OPCODE_ISR, initial_time + 12_340, &payload, qpc_freq)
            .expect("opcode 67");
        assert_eq!(isr.kind, PerfEventKind::Isr);
        assert!((isr.duration_us - 1234.0).abs() < 1e-6);

        let dpc = decode_perfinfo_event(OPCODE_DPC, initial_time + 500, &payload, qpc_freq)
            .expect("opcode 68");
        assert_eq!(dpc.kind, PerfEventKind::Dpc);
        assert!((dpc.duration_us - 50.0).abs() < 1e-6);

        let timer_dpc =
            decode_perfinfo_event(OPCODE_TIMER_DPC, initial_time + 1_000, &payload, qpc_freq)
                .expect("opcode 69");
        assert_eq!(timer_dpc.kind, PerfEventKind::Dpc);
        assert!((timer_dpc.duration_us - 100.0).abs() < 1e-6);

        assert!(decode_perfinfo_event(32, initial_time + 1_000, &payload, qpc_freq).is_none());
        assert!(
            decode_perfinfo_event(OPCODE_DPC, initial_time + 1_000, &payload[..15], qpc_freq)
                .is_none()
        );
        assert!(decode_perfinfo_event(OPCODE_DPC, initial_time + 1_000, &payload, 0).is_none());
        assert!(decode_perfinfo_event(OPCODE_DPC, initial_time - 1, &payload, qpc_freq).is_none());
        assert!(
            decode_perfinfo_event(OPCODE_DPC, initial_time + 100_000_000, &payload, qpc_freq)
                .is_none()
        );
    }

    #[test]
    fn aggregator_verdicts_percentiles_ranking_and_timeline_buckets() {
        let empty = DpcAggregator::bounded(30);
        assert_eq!(empty.verdict(), TraceVerdict::Pending);

        let mut clean = DpcAggregator::bounded(30);
        clean.record(Some("nvlddmkm.sys"), PerfEventKind::Dpc, 120.5, 0.2);
        clean.record(Some("NVLDDMKM.SYS"), PerfEventKind::Dpc, 240.5, 0.8);
        clean.record(Some("dxgkrnl.sys"), PerfEventKind::Isr, 45.0, 2.4);
        let snap_clean = clean.snapshot(false, 3.0, None);
        assert_eq!(snap_clean.verdict, TraceVerdict::Clean);
        assert_eq!(snap_clean.duration_secs, Some(30));
        assert_eq!(snap_clean.total_dpc_events, 2);
        assert_eq!(snap_clean.total_isr_events, 1);
        assert_eq!(snap_clean.over_500us_count, 0);
        assert_eq!(snap_clean.over_1000us_count, 0);
        assert_eq!(snap_clean.highest_dpc_us, 240.5);
        assert_eq!(snap_clean.highest_isr_us, 45.0);
        assert_eq!(snap_clean.drivers[0].driver_name, "nvlddmkm.sys");
        assert_eq!(snap_clean.drivers[0].avg_dpc_us, 180.5);
        assert!(
            snap_clean.drivers[0].p50_dpc_us >= 115.0 && snap_clean.drivers[0].p50_dpc_us <= 125.0
        );
        assert!(
            snap_clean.drivers[0].p99_dpc_us >= 230.0 && snap_clean.drivers[0].p99_dpc_us <= 240.5
        );
        assert_eq!(snap_clean.drivers[0].category, "gpu");
        assert_eq!(snap_clean.timeline_max_us, vec![240.5, 0.0, 45.0]);
        assert!(snap_clean.recent_spikes.is_empty());

        let mut watch = DpcAggregator::bounded(15);
        watch.record(Some("ndis.sys"), PerfEventKind::Dpc, 650.0, 1.1);
        assert_eq!(watch.verdict(), TraceVerdict::Watch);

        let mut high = DpcAggregator::bounded(10);
        high.record(Some("nvlddmkm.sys"), PerfEventKind::Dpc, 420.0, 0.5);
        high.record(Some("rtwlanu.sys"), PerfEventKind::Dpc, 2_850.0, 1.2);
        high.record(Some("ACPI.sys"), PerfEventKind::Isr, 3_400.0, 1.9);
        high.record(None, PerfEventKind::Dpc, 80.0, 25.0);

        let snap_high = high.snapshot(false, 10.0, None);
        assert_eq!(snap_high.verdict, TraceVerdict::High);
        assert_eq!(snap_high.over_500us_count, 2);
        assert_eq!(snap_high.over_1000us_count, 2);
        assert_eq!(snap_high.highest_dpc_us, 2_850.0);
        assert_eq!(snap_high.highest_isr_us, 3_400.0);
        assert_eq!(snap_high.recent_spikes.len(), 2);
        assert_eq!(snap_high.recent_spikes[0].driver_name, "rtwlanu.sys");
        assert_eq!(snap_high.recent_spikes[1].driver_name, "acpi.sys");
        let ranked: Vec<&str> = snap_high
            .drivers
            .iter()
            .map(|d| d.driver_name.as_str())
            .collect();
        assert_eq!(
            ranked,
            vec!["acpi.sys", "rtwlanu.sys", "nvlddmkm.sys", "unknown"]
        );
        assert_eq!(snap_high.timeline_max_us.len(), 10);
        assert_eq!(snap_high.timeline_max_us[0], 420.0);
        assert_eq!(snap_high.timeline_max_us[1], 3_400.0);
        assert_eq!(snap_high.timeline_max_us[9], 80.0);
    }

    #[test]
    fn continuous_mode_rolls_timeline_and_reset_clears_state() {
        let mut agg = DpcAggregator::continuous();
        for sec in 0..(CONTINUOUS_TIMELINE_WINDOW_SECS + 15) {
            agg.record(
                Some("nvlddmkm.sys"),
                PerfEventKind::Dpc,
                20.0 + sec as f64,
                sec as f64 + 0.1,
            );
        }

        let snap = agg.snapshot(true, 400.0, None);
        assert_eq!(snap.duration_secs, None);
        assert_eq!(snap.elapsed_secs, 400.0);
        assert_eq!(snap.timeline_max_us.len(), CONTINUOUS_TIMELINE_WINDOW_SECS);
        assert!(snap.p99_dpc_us >= snap.p95_dpc_us && snap.p95_dpc_us >= snap.p50_dpc_us);
        assert!(snap.dpc_histogram.iter().map(|b| b.count).sum::<u64>() == snap.total_dpc_events);

        agg.reset();
        let after = agg.snapshot(true, 0.0, None);
        assert_eq!(after.verdict, TraceVerdict::Pending);
        assert_eq!(after.total_dpc_events, 0);
        assert_eq!(after.total_isr_events, 0);
        assert!(after.drivers.is_empty());
        assert!(after.timeline_max_us.is_empty());
        assert!(after.recent_spikes.is_empty());
    }

    #[test]
    fn etw_integrity_delta_and_lossless_flag() {
        let base = EtwIntegrity {
            events_lost: 2,
            buffers_lost: 1,
            buffers_written: 100,
            number_of_buffers: 16,
            free_buffers: 12,
        };
        let later = EtwIntegrity {
            events_lost: 2,
            buffers_lost: 1,
            buffers_written: 240,
            number_of_buffers: 16,
            free_buffers: 14,
        };
        let delta = later.since(base);
        assert!(delta.is_lossless());
        assert_eq!(delta.events_lost, 0);
        assert_eq!(delta.buffers_lost, 0);
        assert_eq!(delta.buffers_written, 140);
        assert_eq!(delta.free_buffers, 14);
    }

    #[test]
    fn health_watchdog_triggers_early_abort() {
        assert_eq!(evaluate_trace_health(0.5, 0, 0), None);
        assert_eq!(evaluate_trace_health(1.5, 50, 0), None);
        assert_eq!(
            evaluate_trace_health(DECODE_FAILURE_ABORT_SECS, DECODE_FAILURE_MIN_RAW_EVENTS, 0),
            Some(HealthAbortReason::DecodeMismatch)
        );
        assert_eq!(evaluate_trace_health(DECODE_FAILURE_ABORT_SECS, 3, 0), None);
        assert_eq!(
            evaluate_trace_health(NO_DATA_ABORT_SECS, 0, 0),
            Some(HealthAbortReason::NoEventsReceived)
        );
        assert_eq!(evaluate_trace_health(10.0, 100, 1), None);
    }
}
