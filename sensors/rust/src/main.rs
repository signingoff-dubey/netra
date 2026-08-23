//! NETRA endpoint sensor -- Rust build.
//!
//! ```text
//! netra-sensor --once                          one report as JSON on stdout
//! netra-sensor --orchestrator 127.0.0.1:8000   stream reports to the mesh
//! ```
//!
//! The Python build under `netra/agents/endpoint.py` is the reference. This
//! build emits the identical report shape and is held to the same conformance
//! suite in `tests/test_sensor_conformance.py`.

mod collect;
mod http;
mod json;
mod report;

use std::process::exit;
use std::thread::sleep;
use std::time::Duration;

use collect::Collector;
use report::CONTRACT_VERSION;

const REPORT_PATH: &str = "/api/sensor/report";
const USAGE: &str = "\
netra-sensor -- NETRA endpoint sensor (rust build)

  --once                     emit a single report as JSON on stdout and exit
  --orchestrator HOST:PORT   stream reports to the mesh
  --interval SECONDS         reporting interval (default 1.0)
  --timeout SECONDS          per-report network timeout (default 3.0)
  --help                     this message
";

struct Options {
    once: bool,
    orchestrator: Option<String>,
    interval: Duration,
    timeout: Duration,
}

fn parse_args() -> Options {
    let mut options = Options {
        once: false,
        orchestrator: None,
        interval: Duration::from_secs(1),
        timeout: Duration::from_secs(3),
    };
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--once" => options.once = true,
            "--orchestrator" => options.orchestrator = args.next(),
            "--interval" => {
                options.interval = args
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
                    .map(Duration::from_secs_f64)
                    .unwrap_or(options.interval)
            }
            "--timeout" => {
                options.timeout = args
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
                    .map(Duration::from_secs_f64)
                    .unwrap_or(options.timeout)
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                exit(0);
            }
            other => {
                eprintln!("unknown argument {other:?}\n\n{USAGE}");
                exit(2);
            }
        }
    }
    options
}

fn main() {
    let options = parse_args();
    let mut collector = Collector::new();

    if options.once {
        println!("{}", collector.collect().to_json());
        return;
    }

    let orchestrator = match options.orchestrator {
        Some(target) => target,
        None => {
            eprintln!("one of --once or --orchestrator is required\n\n{USAGE}");
            exit(2);
        }
    };

    eprintln!(
        "netra sensor (rust, contract {}) reporting to {}{} every {:?}",
        CONTRACT_VERSION, orchestrator, REPORT_PATH, options.interval
    );

    loop {
        let body = collector.collect().to_json();
        // A failed post is logged and dropped. Buffering stale host truth
        // would be worse than the gap: the correlation agent reads silence as
        // a tamper signal, which is the honest reading.
        if let Err(err) = http::post_json(&orchestrator, REPORT_PATH, &body, options.timeout) {
            eprintln!("report failed: {err}");
        }
        sleep(options.interval);
    }
}
