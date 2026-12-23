use etw_dpc::{DpcTracer, TraceConfig};
use std::time::Duration;

fn main() {
    let secs = std::env::args()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(5);

    let config = TraceConfig {
        duration: Some(Duration::from_secs(secs)),
        ..TraceConfig::default()
    };

    println!("Starting ETW DPC/ISR trace for {secs}s (requires administrator on Windows)...");
    let tracer = match DpcTracer::start(config) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    };

    let snapshot = match tracer.wait() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("trace aborted: {err}");
            std::process::exit(1);
        }
    };

    println!(
        "Verdict: {:?} | DPC: {} (p99 {:.2} us, max {:.2} us) | ISR: {} (max {:.2} us) | Lost: {} ev / {} buf",
        snapshot.verdict,
        snapshot.total_dpc_events,
        snapshot.p99_dpc_us,
        snapshot.highest_dpc_us,
        snapshot.total_isr_events,
        snapshot.highest_isr_us,
        snapshot.integrity.events_lost,
        snapshot.integrity.buffers_lost,
    );
    for driver in snapshot.drivers.iter().take(10) {
        println!(
            "  {:<24} {:<10} p99={:>7.2} us  p99.9={:>7.2} us  max_dpc={:>8.2} us  max_isr={:>8.2} us  ({})",
            driver.driver_name,
            driver.category,
            driver.p99_dpc_us,
            driver.p999_dpc_us,
            driver.max_dpc_us,
            driver.max_isr_us,
            driver.label
        );
    }
}
