# etw-dpc

Lightweight Windows ETW kernel tracer for Deferred Procedure Call (DPC) and Interrupt Service Routine (ISR) latency.
It decodes `PerfInfo` events in real time, resolves routine pointers back to loaded `.sys` drivers, and aggregates per-driver peak and average execution times.

## Features

- Dedicated named ETW System Logger (`EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE`) with configurable session name and GUID.
- Pure, cross-platform `PerfInfo` event decoder (`DPC`, `TimerDPC`, `ThreadDPC`, `ISR`, `ISR-MSI`).
- Kernel module resolution via `NtQuerySystemInformation(SystemModuleInformation)` with `EnumDeviceDrivers` fallback.
- Built-in catalog of 53 common Windows kernel drivers for human-readable labels and notes.
- Bounded RAII lifecycle with early health-check abort and deterministic thread/handle teardown.
- Optional `serde` feature for serializing snapshots and driver statistics.

## Installation

This crate is not yet published on crates.io. Add it directly from Git:

```toml
[dependencies]
etw-dpc = { git = "https://github.com/latence-labs/etw-dpc", tag = "v0.1.0" }
```

Enable the optional `serde` feature to serialize snapshots and driver statistics:

```toml
[dependencies]
etw-dpc = { git = "https://github.com/latence-labs/etw-dpc", tag = "v0.1.0", features = ["serde"] }
```

## Usage

```rust
use etw_dpc::{DpcTracer, TraceConfig};
use std::time::Duration;

fn main() -> Result<(), etw_dpc::DpcError> {
    let config = TraceConfig {
        duration: Duration::from_secs(10),
        ..TraceConfig::default()
    };

    let tracer = DpcTracer::start(config)?;
    let snapshot = tracer.wait()?;

    println!("Verdict: {:?} | Highest DPC: {:.2} us", snapshot.verdict, snapshot.highest_dpc_us);
    for driver in snapshot.drivers.iter().take(5) {
        println!("{}  max={:.2} us  avg={:.2} us", driver.driver_name, driver.max_dpc_us, driver.avg_dpc_us);
    }
    Ok(())
}
```

## Requirements

- Windows 10/11 with administrator privileges to start a kernel ETW System Logger session (Windows allows up to 8 concurrent system loggers).
- Pure decoding, module parsing, aggregation, and catalog lookups compile and pass unit tests on non-Windows targets.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
