//! Windows ETW `PerfInfo` kernel event decoder and real-time System Logger session.

#[cfg(target_os = "windows")]
use crate::{DpcError, TraceConfig};

/// Default ETW System Logger session name.
pub const DEFAULT_SESSION_NAME: &str = "etw-dpc-tracer";

/// `PerfInfo` kernel provider GUID `{ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}`.
pub const PERFINFO_GUID_U128: u128 = 0xce1dbfb4_137e_4da6_87b0_3f59aa102cbc;

/// Default Wnode GUID for the ETW System Logger (distinct from `SystemTraceControlGuid`).
pub const DEFAULT_SESSION_GUID_U128: u128 = 0x9a4f7c21_6e3b_4d82_a51e_2c8b4f109e73;

/// `PerfInfo` opcode 50: Message-Signaled Interrupt (`ISR-MSI`).
pub const OPCODE_ISR_MSI: u8 = 50;
/// `PerfInfo` opcode 66: Threaded DPC (`ThreadDPC`).
pub const OPCODE_THREADED_DPC: u8 = 66;
/// `PerfInfo` opcode 67: Legacy hardware Interrupt Service Routine (`ISR`).
pub const OPCODE_ISR: u8 = 67;
/// `PerfInfo` opcode 68: Deferred Procedure Call (`DPC`).
pub const OPCODE_DPC: u8 = 68;
/// `PerfInfo` opcode 69: Timer DPC (`TimerDPC`).
pub const OPCODE_TIMER_DPC: u8 = 69;

/// Upper bound on decoded routine duration (10 s in microseconds).
pub const MAX_VALID_DURATION_US: f64 = 10_000_000.0;

/// Kind of kernel execution event decoded from `PerfInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum PerfEventKind {
    Dpc,
    Isr,
}

/// Decoded `PerfInfo` DPC or ISR execution sample.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct DecodedPerfEvent {
    pub kind: PerfEventKind,
    pub routine_addr: u64,
    pub duration_us: f64,
}

/// ETW capture integrity counters reported by Windows (`ControlTraceW(QUERY)` / `EVENT_TRACE_PROPERTIES`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct EtwIntegrity {
    pub events_lost: u64,
    pub buffers_lost: u64,
    pub buffers_written: u64,
    pub number_of_buffers: u32,
    pub free_buffers: u32,
}

impl EtwIntegrity {
    /// Returns `true` when zero events and zero buffers were dropped by ETW.
    pub const fn is_lossless(&self) -> bool {
        self.events_lost == 0 && self.buffers_lost == 0
    }

    /// Computes monotonic delta counters relative to a `baseline` captured at reset time.
    pub const fn since(&self, baseline: Self) -> Self {
        Self {
            events_lost: self.events_lost.saturating_sub(baseline.events_lost),
            buffers_lost: self.buffers_lost.saturating_sub(baseline.buffers_lost),
            buffers_written: self
                .buffers_written
                .saturating_sub(baseline.buffers_written),
            number_of_buffers: self.number_of_buffers,
            free_buffers: self.free_buffers,
        }
    }
}

/// Decodes a 64-bit Windows `PerfInfo` DPC (`66`, `68`, `69`) or ISR (`50`, `67`) record.
///
/// Expected payload layout (`ClientContext = 1`, QPC clock):
/// - `0..8`: `initial_time: u64` (QPC ticks at routine entry)
/// - `8..16`: `routine_addr: u64` (kernel routine pointer)
pub fn decode_perfinfo_event(
    opcode: u8,
    timestamp: u64,
    user_data: &[u8],
    qpc_freq: u64,
) -> Option<DecodedPerfEvent> {
    if qpc_freq == 0 || user_data.len() < 16 {
        return None;
    }

    let kind = match opcode {
        OPCODE_DPC | OPCODE_TIMER_DPC | OPCODE_THREADED_DPC => PerfEventKind::Dpc,
        OPCODE_ISR | OPCODE_ISR_MSI => PerfEventKind::Isr,
        _ => return None,
    };

    let initial_time = u64::from_le_bytes(user_data[0..8].try_into().ok()?);
    let routine_addr = u64::from_le_bytes(user_data[8..16].try_into().ok()?);

    if timestamp < initial_time {
        return None;
    }

    let delta_ticks = timestamp - initial_time;
    let duration_us = (delta_ticks as f64) * 1_000_000.0 / (qpc_freq as f64);
    if !duration_us.is_finite() || duration_us < 0.0 || duration_us >= MAX_VALID_DURATION_US {
        return None;
    }

    Some(DecodedPerfEvent {
        kind,
        routine_addr,
        duration_us,
    })
}

/// Queries live ETW capture integrity counters (`EventsLost`, `RealTimeBuffersLost`,
/// `LogBuffersLost`, `BuffersWritten`) for an active session matching `session_name`.
pub fn query_session_integrity(session_name: &str) -> Option<EtwIntegrity> {
    #[cfg(target_os = "windows")]
    {
        win::query_session_integrity(session_name)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = session_name;
        None
    }
}

/// Stops an active kernel ETW session matching `session_name`.
/// Returns `true` if the session existed and was stopped.
pub fn stop_session_by_name(session_name: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        win::stop_session_by_name(session_name)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = session_name;
        false
    }
}

#[cfg(target_os = "windows")]
pub(crate) use win::{open_and_spawn_consumer, query_qpc_frequency, start_dpc_session};

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use crate::modules::KernelModuleTable;
    use crate::{DpcAggregator, SpikeCallback, TraceSnapshot};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_NO_SYSTEM_RESOURCES,
        ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR,
    };
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
        EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_DPC,
        EVENT_TRACE_FLAG_INTERRUPT, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESSTRACE_HANDLE,
        PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_RAW_TIMESTAMP,
        PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
    };
    use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};

    const PERFINFO_GUID: GUID = GUID::from_u128(PERFINFO_GUID_U128);

    fn encode_wide_nul(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct EventTracePropertiesBuf {
        words: Vec<u64>,
    }

    impl EventTracePropertiesBuf {
        fn new(name_w: &[u16], session_guid: u128, start_cfg: Option<&TraceConfig>) -> Self {
            let header_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let name_bytes = std::mem::size_of_val(name_w);
            let tail_bytes = if start_cfg.is_some() {
                name_bytes
            } else {
                // Leave room for ControlTraceW to write back the logger name and log file name.
                name_bytes.max(128 * std::mem::size_of::<u16>()) + 128 * std::mem::size_of::<u16>()
            };
            let word_count = (header_size + tail_bytes).div_ceil(std::mem::size_of::<u64>());
            let mut words = vec![0u64; word_count];
            let actual_buf_bytes = word_count * std::mem::size_of::<u64>();

            // SAFETY: `words` is 8-byte aligned and at least `size_of::<EVENT_TRACE_PROPERTIES>()`.
            let props = unsafe { &mut *(words.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
            props.Wnode.BufferSize = actual_buf_bytes as u32;
            props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            props.Wnode.ClientContext = 1; // QPC clock resolution
            props.Wnode.Guid = GUID::from_u128(session_guid);
            props.LoggerNameOffset = header_size as u32;
            props.LogFileNameOffset = 0;

            if let Some(cfg) = start_cfg {
                props.BufferSize = cfg.buffer_size_kb;
                props.MinimumBuffers = cfg.min_buffers;
                props.MaximumBuffers = cfg.max_buffers;
                props.FlushTimer = cfg.flush_timer_secs;
                props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
                props.EnableFlags = EVENT_TRACE_FLAG_DPC | EVENT_TRACE_FLAG_INTERRUPT;
            }

            // SAFETY: `header_size + name_bytes <= actual_buf_bytes` and ranges do not overlap.
            unsafe {
                let dst = words
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(header_size)
                    .cast::<u16>();
                std::ptr::copy_nonoverlapping(name_w.as_ptr(), dst, name_w.len());
            }

            Self { words }
        }

        fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
            self.words.as_mut_ptr().cast()
        }

        fn read_integrity(&self) -> EtwIntegrity {
            // SAFETY: `words` is 8-byte aligned and holds an initialized `EVENT_TRACE_PROPERTIES`.
            let props = unsafe { &*(self.words.as_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
            EtwIntegrity {
                events_lost: u64::from(props.EventsLost),
                buffers_lost: u64::from(props.RealTimeBuffersLost)
                    .saturating_add(u64::from(props.LogBuffersLost)),
                buffers_written: u64::from(props.BuffersWritten),
                number_of_buffers: props.NumberOfBuffers,
                free_buffers: props.FreeBuffers,
            }
        }
    }

    pub(crate) fn query_qpc_frequency() -> Result<u64, DpcError> {
        let mut freq: i64 = 0;
        // SAFETY: `freq` is a valid stack slot for the duration of the call.
        unsafe { QueryPerformanceFrequency(&mut freq) }
            .map_err(|err| DpcError::QpcUnavailable(err.to_string()))?;
        u64::try_from(freq)
            .ok()
            .filter(|&f| f > 0)
            .ok_or_else(|| DpcError::QpcUnavailable("QPC frequency must be positive".to_string()))
    }

    pub(super) fn query_session_integrity(session_name: &str) -> Option<EtwIntegrity> {
        let name_w = encode_wide_nul(session_name);
        let mut props = EventTracePropertiesBuf::new(&name_w, DEFAULT_SESSION_GUID_U128, None);
        // SAFETY: `name_w` is NUL-terminated UTF-16 and `props` holds a valid sized buffer.
        let status = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                PCWSTR(name_w.as_ptr()),
                props.as_mut_ptr(),
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if status == ERROR_SUCCESS {
            Some(props.read_integrity())
        } else {
            None
        }
    }

    pub(super) fn stop_session_by_name(session_name: &str) -> bool {
        stop_session_with_integrity(session_name).0
    }

    pub(crate) fn stop_session_with_integrity(session_name: &str) -> (bool, Option<EtwIntegrity>) {
        let name_w = encode_wide_nul(session_name);
        let mut props = EventTracePropertiesBuf::new(&name_w, DEFAULT_SESSION_GUID_U128, None);
        // SAFETY: `name_w` is NUL-terminated UTF-16 and `props` holds a valid sized buffer.
        let status = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                PCWSTR(name_w.as_ptr()),
                props.as_mut_ptr(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if status == ERROR_SUCCESS {
            (true, Some(props.read_integrity()))
        } else {
            (false, None)
        }
    }

    pub(crate) struct KernelSessionGuard {
        session_name: String,
        active: bool,
    }

    impl Drop for KernelSessionGuard {
        fn drop(&mut self) {
            if self.active {
                self.active = false;
                let _ = stop_session_by_name(&self.session_name);
            }
        }
    }

    pub(crate) fn start_dpc_session(config: &TraceConfig) -> Result<KernelSessionGuard, DpcError> {
        let name_w = encode_wide_nul(&config.session_name);
        let mut handle = CONTROLTRACE_HANDLE::default();
        let mut props = EventTracePropertiesBuf::new(&name_w, config.session_guid, Some(config));

        // SAFETY: `name_w`, `handle`, and `props` remain valid for the duration of `StartTraceW`.
        let mut status =
            unsafe { StartTraceW(&mut handle, PCWSTR(name_w.as_ptr()), props.as_mut_ptr()) };

        if status == ERROR_ALREADY_EXISTS {
            let _ = stop_session_by_name(&config.session_name);
            handle = CONTROLTRACE_HANDLE::default();
            let mut retry_props =
                EventTracePropertiesBuf::new(&name_w, config.session_guid, Some(config));
            // SAFETY: Same preconditions as the initial `StartTraceW` call.
            status = unsafe {
                StartTraceW(
                    &mut handle,
                    PCWSTR(name_w.as_ptr()),
                    retry_props.as_mut_ptr(),
                )
            };
        }

        if status == ERROR_SUCCESS {
            return Ok(KernelSessionGuard {
                session_name: config.session_name.clone(),
                active: true,
            });
        }

        Err(map_start_trace_error(status))
    }

    fn map_start_trace_error(status: WIN32_ERROR) -> DpcError {
        if status == ERROR_NO_SYSTEM_RESOURCES {
            return DpcError::SystemLoggerSlotsExhausted { code: status.0 };
        }
        if status == ERROR_ACCESS_DENIED {
            return DpcError::AccessDenied { code: status.0 };
        }
        DpcError::SessionStartFailed { code: status.0 }
    }

    struct EtwCallbackContext {
        logger_name_w: Vec<u16>,
        stop_requested: Arc<AtomicBool>,
        reset_generation: Arc<AtomicU64>,
        seen_reset_gen: u64,
        raw_perfinfo_events: Arc<AtomicU64>,
        decoded_events: Arc<AtomicU64>,
        integrity: Arc<Mutex<EtwIntegrity>>,
        duration: Option<Duration>,
        deadline: Option<Instant>,
        started_at: Instant,
        start_qpc: u64,
        inv_qpc_freq: f64,
        last_publish: Instant,
        publish_interval: Duration,
        spike_threshold_us: f64,
        qpc_freq: u64,
        modules: KernelModuleTable,
        aggregator: DpcAggregator,
        on_publish: Box<dyn FnMut(TraceSnapshot) + Send>,
        on_spike: Option<SpikeCallback>,
    }

    fn current_qpc() -> u64 {
        let mut count = 0i64;
        // SAFETY: `count` is a valid stack slot for the duration of the call.
        if unsafe { QueryPerformanceCounter(&mut count) }.is_ok() && count > 0 {
            count as u64
        } else {
            0
        }
    }

    #[inline]
    fn maybe_apply_reset(ctx: &mut EtwCallbackContext) {
        let current_gen = ctx.reset_generation.load(Ordering::Acquire);
        if current_gen != ctx.seen_reset_gen {
            ctx.seen_reset_gen = current_gen;
            ctx.aggregator.reset();
            let now = Instant::now();
            ctx.started_at = now;
            ctx.deadline = ctx.duration.map(|d| now + d);
            ctx.start_qpc = current_qpc();
            ctx.last_publish = now;
        }
    }

    unsafe extern "system" fn etw_event_record_callback(event_record: *mut EVENT_RECORD) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if event_record.is_null() {
                return;
            }
            // SAFETY: ETW passes a valid `EVENT_RECORD` for the duration of the callback.
            let record = unsafe { &*event_record };
            if record.UserContext.is_null() || record.EventHeader.ProviderId != PERFINFO_GUID {
                return;
            }
            let opcode = record.EventHeader.EventDescriptor.Opcode;
            if !matches!(
                opcode,
                OPCODE_ISR_MSI | OPCODE_THREADED_DPC | OPCODE_ISR | OPCODE_DPC | OPCODE_TIMER_DPC
            ) {
                return;
            }
            // SAFETY: `UserContext` points to `EtwCallbackContext`, accessed solely on the
            // single `ProcessTrace` thread until `CloseTrace` returns.
            let ctx = unsafe { &mut *(record.UserContext.cast::<EtwCallbackContext>()) };
            maybe_apply_reset(ctx);
            ctx.raw_perfinfo_events.fetch_add(1, Ordering::Relaxed);
            let user_len = record.UserDataLength as usize;
            if user_len < 16 || record.UserData.is_null() {
                return;
            }
            let Ok(timestamp) = u64::try_from(record.EventHeader.TimeStamp) else {
                return;
            };
            // SAFETY: ETW guarantees `UserData` contains `UserDataLength` readable bytes.
            let user_data =
                unsafe { std::slice::from_raw_parts(record.UserData.cast::<u8>(), user_len) };
            if let Some(decoded) = decode_perfinfo_event(opcode, timestamp, user_data, ctx.qpc_freq)
            {
                ctx.decoded_events.fetch_add(1, Ordering::Relaxed);
                let driver = ctx.modules.resolve(decoded.routine_addr);
                let elapsed = if ctx.start_qpc > 0 {
                    timestamp.saturating_sub(ctx.start_qpc) as f64 * ctx.inv_qpc_freq
                } else {
                    ctx.started_at.elapsed().as_secs_f64()
                };
                let cpu = Some(unsafe { record.BufferContext.Anonymous.ProcessorIndex });
                ctx.aggregator.record_with_cpu(
                    driver,
                    decoded.kind,
                    decoded.duration_us,
                    elapsed,
                    cpu,
                );
                if decoded.duration_us >= ctx.spike_threshold_us {
                    if let Some(cb) = ctx.on_spike.as_mut() {
                        cb(driver, decoded.kind, decoded.duration_us);
                    }
                }
            }
        }));
    }

    unsafe extern "system" fn etw_buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if logfile.is_null() {
                return 0;
            }
            // SAFETY: ETW passes a valid `EVENT_TRACE_LOGFILEW` for the duration of the callback.
            let log = unsafe { &*logfile };
            if log.Context.is_null() {
                return 0;
            }
            // SAFETY: `Context` points to `EtwCallbackContext`, accessed solely on the
            // single `ProcessTrace` thread until `CloseTrace` returns.
            let ctx = unsafe { &mut *(log.Context.cast::<EtwCallbackContext>()) };
            maybe_apply_reset(ctx);
            let deadline_reached = ctx.deadline.is_some_and(|d| Instant::now() >= d);
            let stop_now = ctx.stop_requested.load(Ordering::Acquire) || deadline_reached;
            if stop_now || ctx.last_publish.elapsed() >= ctx.publish_interval {
                let elapsed = ctx.started_at.elapsed().as_secs_f64();
                let mut snap = ctx.aggregator.snapshot(!stop_now, elapsed, None);
                if let Ok(integrity) = ctx.integrity.lock() {
                    snap.integrity = *integrity;
                }
                (ctx.on_publish)(snap);
                ctx.last_publish = Instant::now();
            }
            if stop_now {
                0
            } else {
                1
            }
        }))
        .unwrap_or(0)
    }

    fn is_invalid_process_trace_handle(handle: PROCESSTRACE_HANDLE) -> bool {
        handle.Value == 0 || handle.Value == u64::MAX || handle.Value == (usize::MAX as u64)
    }

    pub(crate) struct ActiveTraceConsumer {
        session_name: String,
        duration_secs: Option<u32>,
        stop_requested: Arc<AtomicBool>,
        process_done: Arc<AtomicBool>,
        raw_perfinfo_events: Arc<AtomicU64>,
        decoded_events: Arc<AtomicU64>,
        process_error: Arc<Mutex<Option<DpcError>>>,
        process_thread: Option<JoinHandle<()>>,
        trace_handle: u64,
        ctx_ptr: *mut EtwCallbackContext,
    }

    impl ActiveTraceConsumer {
        pub(crate) fn is_done(&self) -> bool {
            self.process_done.load(Ordering::Acquire)
        }

        pub(crate) fn raw_perfinfo_events(&self) -> u64 {
            self.raw_perfinfo_events.load(Ordering::Relaxed)
        }

        pub(crate) fn decoded_events(&self) -> u64 {
            self.decoded_events.load(Ordering::Relaxed)
        }

        pub(crate) fn finish(mut self) -> (DpcAggregator, Option<EtwIntegrity>, Option<DpcError>) {
            self.stop_requested.store(true, Ordering::SeqCst);
            let (_, stop_integrity) = stop_session_with_integrity(&self.session_name);
            if let Some(handle) = self.process_thread.take() {
                let _ = handle.join();
            }
            if self.trace_handle != 0 {
                let raw = self.trace_handle;
                self.trace_handle = 0;
                // SAFETY: `process_thread` has already joined, so the handle is no longer in use.
                unsafe {
                    let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: raw });
                }
            }
            let aggregator = if !self.ctx_ptr.is_null() {
                let ptr = self.ctx_ptr;
                self.ctx_ptr = std::ptr::null_mut();
                // SAFETY: `process_thread` has joined and `CloseTrace` has returned; no ETW
                // callback can access `ptr` again.
                let ctx = unsafe { Box::from_raw(ptr) };
                ctx.aggregator
            } else {
                DpcAggregator::new(self.duration_secs)
            };
            let err = self
                .process_error
                .lock()
                .ok()
                .and_then(|mut slot| slot.take());
            (aggregator, stop_integrity, err)
        }
    }

    impl Drop for ActiveTraceConsumer {
        fn drop(&mut self) {
            self.stop_requested.store(true, Ordering::SeqCst);
            if self.process_thread.is_some() || self.trace_handle != 0 {
                let _ = stop_session_by_name(&self.session_name);
            }
            if let Some(handle) = self.process_thread.take() {
                let _ = handle.join();
            }
            if self.trace_handle != 0 {
                let raw = self.trace_handle;
                self.trace_handle = 0;
                // SAFETY: `process_thread` has already joined.
                unsafe {
                    let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: raw });
                }
            }
            if !self.ctx_ptr.is_null() {
                let ptr = self.ctx_ptr;
                self.ctx_ptr = std::ptr::null_mut();
                // SAFETY: `process_thread` joined and `CloseTrace` completed above.
                unsafe {
                    drop(Box::from_raw(ptr));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_and_spawn_consumer(
        config: &TraceConfig,
        duration_secs: Option<u32>,
        started_at: Instant,
        deadline: Option<Instant>,
        qpc_freq: u64,
        modules: KernelModuleTable,
        stop_requested: Arc<AtomicBool>,
        reset_generation: Arc<AtomicU64>,
        integrity: Arc<Mutex<EtwIntegrity>>,
        on_publish: impl FnMut(TraceSnapshot) + Send + 'static,
        on_spike: Option<SpikeCallback>,
    ) -> Result<ActiveTraceConsumer, DpcError> {
        let start_qpc = current_qpc();
        let inv_qpc_freq = if qpc_freq > 0 {
            1.0 / (qpc_freq as f64)
        } else {
            0.0
        };
        let raw_perfinfo_events = Arc::new(AtomicU64::new(0));
        let decoded_events = Arc::new(AtomicU64::new(0));
        let ctx = Box::new(EtwCallbackContext {
            logger_name_w: encode_wide_nul(&config.session_name),
            stop_requested: Arc::clone(&stop_requested),
            reset_generation,
            seen_reset_gen: 0,
            raw_perfinfo_events: Arc::clone(&raw_perfinfo_events),
            decoded_events: Arc::clone(&decoded_events),
            integrity,
            duration: config.duration,
            deadline,
            started_at,
            start_qpc,
            inv_qpc_freq,
            last_publish: started_at,
            publish_interval: config.publish_interval,
            spike_threshold_us: config.spike_threshold_us,
            qpc_freq,
            modules,
            aggregator: DpcAggregator::with_spike_threshold(
                duration_secs,
                config.spike_threshold_us,
            ),
            on_publish: Box::new(on_publish),
            on_spike,
        });
        let ctx_ptr = Box::into_raw(ctx);

        let mut logfile = EVENT_TRACE_LOGFILEW {
            // SAFETY: `ctx_ptr` was just allocated via `Box::into_raw` and is uniquely owned here.
            LoggerName: PWSTR(unsafe { (*ctx_ptr).logger_name_w.as_mut_ptr() }),
            BufferCallback: Some(etw_buffer_callback),
            Context: ctx_ptr.cast(),
            ..Default::default()
        };
        logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
            | PROCESS_TRACE_MODE_EVENT_RECORD
            | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
        logfile.Anonymous2.EventRecordCallback = Some(etw_event_record_callback);

        // SAFETY: `logfile` and the heap-allocated `ctx_ptr` remain valid until `CloseTrace`.
        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if is_invalid_process_trace_handle(trace_handle) {
            // SAFETY: Called immediately after `OpenTraceW` reported an invalid handle.
            let last_err = unsafe { windows::Win32::Foundation::GetLastError() };
            // SAFETY: `OpenTraceW` failed; no thread or ETW consumer holds `ctx_ptr`.
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
            return Err(DpcError::TraceOpenFailed { code: last_err.0 });
        }

        let raw_handle = trace_handle.Value;
        let process_done = Arc::new(AtomicBool::new(false));
        let process_error: Arc<Mutex<Option<DpcError>>> = Arc::new(Mutex::new(None));
        let done_flag = Arc::clone(&process_done);
        let err_slot = Arc::clone(&process_error);

        let spawn_res = std::thread::Builder::new()
            .name("etw-dpc-consumer".to_string())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE { Value: raw_handle }];
                // SAFETY: `raw_handle` is an open ETW trace handle owned until `CloseTrace`
                // runs after this thread joins.
                let status = unsafe { ProcessTrace(&handles, None, None) };
                if status != ERROR_SUCCESS
                    && status != ERROR_CANCELLED
                    && status != ERROR_WMI_INSTANCE_NOT_FOUND
                {
                    if let Ok(mut guard) = err_slot.lock() {
                        *guard = Some(DpcError::ProcessTraceFailed { code: status.0 });
                    }
                }
                done_flag.store(true, Ordering::Release);
            });

        match spawn_res {
            Ok(thread) => Ok(ActiveTraceConsumer {
                session_name: config.session_name.clone(),
                duration_secs,
                stop_requested,
                process_done,
                raw_perfinfo_events,
                decoded_events,
                process_error,
                process_thread: Some(thread),
                trace_handle: raw_handle,
                ctx_ptr,
            }),
            Err(err) => {
                // SAFETY: Consumer thread never started, so we uniquely own both resources.
                unsafe {
                    let _ = CloseTrace(trace_handle);
                    drop(Box::from_raw(ctx_ptr));
                }
                Err(DpcError::ThreadSpawn(err))
            }
        }
    }
}
