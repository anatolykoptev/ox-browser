//! Lightpanda latency histogram.
//!
//! The fixed counter set lives in [`crate::metrics`]; latency needs a
//! histogram, so it follows the same small hand-rolled shape as the rate-limit
//! histogram. There are no labels: the hop has no per-domain label surface, and
//! per-domain cardinality would be unbounded.

use std::fmt::Write;
use std::sync::Mutex;
use std::time::Duration;

/// Upper bounds (seconds) of the latency histogram; `+Inf` is implicit.
/// Lightpanda's useful range is sub-second through the default 10 s page budget.
const BUCKETS: [f64; 8] = [0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 45.0];

struct LatencyStats {
    /// Non-cumulative per-bucket counts; the last slot is `+Inf`.
    buckets: [u64; BUCKETS.len() + 1],
    count: u64,
    sum_secs: f64,
}

impl LatencyStats {
    fn record(&mut self, latency: Duration) {
        let secs = latency.as_secs_f64();
        let slot = BUCKETS
            .iter()
            .position(|&bound| secs <= bound)
            .unwrap_or(BUCKETS.len());
        self.buckets[slot] += 1;
        self.count += 1;
        self.sum_secs += secs;
    }
}

impl Default for LatencyStats {
    fn default() -> Self {
        Self {
            buckets: [0; BUCKETS.len() + 1],
            count: 0,
            sum_secs: 0.0,
        }
    }
}

static LATENCY: Mutex<LatencyStats> = Mutex::new(LatencyStats {
    buckets: [0; BUCKETS.len() + 1],
    count: 0,
    sum_secs: 0.0,
});

/// Record one Lightpanda hop attempt's wall latency, whatever its outcome.
/// The outcome counters in [`crate::metrics`] carry the verdict split.
pub fn record_latency(latency: Duration) {
    let mut stats = LATENCY.lock().unwrap_or_else(|e| e.into_inner());
    stats.record(latency);
}

/// Append the histogram to `out` in Prometheus text exposition format.
pub fn render_into(out: &mut String) {
    let stats = LATENCY.lock().unwrap_or_else(|e| e.into_inner());
    render_stats(out, &stats);
}

fn render_stats(out: &mut String, stats: &LatencyStats) {
    out.push_str(
        "# HELP oxbrowser_lightpanda_latency_seconds Lightpanda hop wall latency in seconds, including connect, navigation, network-idle wait and HTML evaluation, for every attempt outcome.\n# TYPE oxbrowser_lightpanda_latency_seconds histogram\n",
    );
    let mut cumulative = 0;
    for (i, bound) in BUCKETS.iter().enumerate() {
        cumulative += stats.buckets[i];
        let _ = writeln!(
            out,
            "oxbrowser_lightpanda_latency_seconds_bucket{{le=\"{bound}\"}} {cumulative}"
        );
    }
    let _ = writeln!(
        out,
        "oxbrowser_lightpanda_latency_seconds_bucket{{le=\"+Inf\"}} {}",
        stats.count
    );
    let _ = writeln!(
        out,
        "oxbrowser_lightpanda_latency_seconds_sum {}",
        stats.sum_secs
    );
    let _ = writeln!(
        out,
        "oxbrowser_lightpanda_latency_seconds_count {}",
        stats.count
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line_value(body: &str, prefix: &str) -> Option<f64> {
        body.lines()
            .find(|line| line.starts_with(prefix))
            .and_then(|line| line.rsplit(' ').next())
            .and_then(|value| value.parse().ok())
    }

    #[test]
    fn latency_histogram_is_cumulative() {
        let mut stats = LatencyStats::default();
        stats.record(Duration::ZERO);
        stats.record(Duration::from_millis(300));
        stats.record(Duration::from_secs(12));

        let mut body = String::new();
        render_stats(&mut body, &stats);

        assert_eq!(
            line_value(
                &body,
                "oxbrowser_lightpanda_latency_seconds_bucket{le=\"0.1\"}"
            ),
            Some(1.0)
        );
        assert_eq!(
            line_value(
                &body,
                "oxbrowser_lightpanda_latency_seconds_bucket{le=\"0.5\"}"
            ),
            Some(2.0)
        );
        assert_eq!(
            line_value(
                &body,
                "oxbrowser_lightpanda_latency_seconds_bucket{le=\"10\"}"
            ),
            Some(2.0)
        );
        assert_eq!(
            line_value(
                &body,
                "oxbrowser_lightpanda_latency_seconds_bucket{le=\"+Inf\"}"
            ),
            Some(3.0)
        );
        assert_eq!(
            line_value(&body, "oxbrowser_lightpanda_latency_seconds_count"),
            Some(3.0)
        );
    }
}
