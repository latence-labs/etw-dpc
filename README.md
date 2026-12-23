# etw-dpc

Lightweight Windows ETW kernel tracer for Deferred Procedure Call (DPC) and Interrupt Service Routine (ISR) latency.
It decodes `PerfInfo` events in real time, resolves routine pointers back to loaded `.sys` drivers, and computes zero-allocation per-driver percentiles (`p50`, `p95`, `p99`, `p99.9`), peaks, histograms, and ETW capture integrity counters.

## Features

- Dedicated named ETW System Logger (`EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE`) with configurable session name and GUID.
- Bounded (`duration: Some(...)`) and continuous (`duration: None`) tracing modes with live `DpcTracer::reset_stats()` without restarting the ETW session.
- Zero-allocation logarithmic latency histograms (`LatencyHistogram`) exposing per-driver and global `p50`, `p95`, `p99`, `p99.9` percentiles plus display buckets.
- Capture integrity reporting (`EtwIntegrity`: `events_lost`, `buffers_lost`, `buffers_written`, `number_of_buffers`, `free_buffers`) via `ControlTraceW(EVENT_TRACE_CONTROL_QUERY)`.
- Pure, cross-platform `PerfInfo` event decoder (`DPC`, `TimerDPC`, `ThreadDPC`, `ISR`, `ISR-MSI`).
- Kernel module resolution via `NtQuerySystemInformation(SystemModuleInformation)` with `EnumDeviceDrivers` fallback.
- Built-in catalog of 100+ common Windows kernel drivers for factual labels and notes.
- Optional `serde` feature for serializing snapshots, integrity metrics, histograms, and driver statistics.

## Installation

Add `etw-dpc` directly from Git:

```toml
[dependencies]
etw-dpc = { git = "https://github.com/latence-labs/etw-dpc", tag = "v0.2.0" }
```

With `serde` serialization enabled:

```toml
[dependencies]
etw-dpc = { git = "https://github.com/latence-labs/etw-dpc", tag = "v0.2.0", features = ["serde"] }
```

## Usage

```rust
use etw_dpc::{DpcTracer, TraceConfig};
use std::time::Duration;

fn main() -> Result<(), etw_dpc::DpcError> {
    let config = TraceConfig {
        duration: Some(Duration::from_secs(10)), // or None for continuous mode
        ..TraceConfig::default()
    };

    let tracer = DpcTracer::start(config)?;
    let snapshot = tracer.wait()?;

    println!(
        "Verdict: {:?} | p99: {:.2} us | Max DPC: {:.2} us | Lost events: {}",
        snapshot.verdict,
        snapshot.p99_dpc_us,
        snapshot.highest_dpc_us,
        snapshot.integrity.events_lost,
    );
    for driver in snapshot.drivers.iter().take(5) {
        println!(
            "{}  p99={:.2} us  p99.9={:.2} us  max={:.2} us",
            driver.driver_name, driver.p99_dpc_us, driver.p999_dpc_us, driver.max_dpc_us
        );
    }
    Ok(())
}
```

## Requirements

- Windows 10/11 with administrator privileges to start a kernel ETW System Logger session (Windows allows up to 8 concurrent system loggers).
- Pure decoding, module parsing, histogram percentiles, aggregation, and catalog lookups compile and pass unit tests on non-Windows targets.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
