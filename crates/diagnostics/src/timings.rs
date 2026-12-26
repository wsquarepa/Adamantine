//! Tracing layer that records span close times and renders the `--timings` report.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use time::macros::format_description;
use tracing::Subscriber;
use tracing::span::{Attributes, Id, Record};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context as LayerContext;
use tracing_subscriber::registry::LookupSpan;

use super::format::FieldVisitor;
use super::io_helpers::{create_output_file, local_now};

const DEFAULT_TIMESTAMP: &str = "1970-01-01 00:00:00.000 +00:00";

pub(super) struct TimingCollector {
    path: PathBuf,
    run_mode: String,
    start_instant: Instant,
    start_wall: time::OffsetDateTime,
    samples: Vec<TimingSample>,
}

pub(crate) struct TimingSample {
    pub(crate) operation: String,
    pub(crate) elapsed_ms: f64,
    pub(crate) result: Option<String>,
    pub(crate) fields: Vec<(String, String)>,
}

#[derive(Default)]
struct TimingAggregate {
    count: usize,
    ok_count: usize,
    error_count: usize,
    total_ms: f64,
    max_ms: f64,
}

impl TimingCollector {
    pub(super) fn new(path: PathBuf, run_mode: &str) -> Self {
        Self {
            path,
            run_mode: run_mode.to_owned(),
            start_instant: Instant::now(),
            start_wall: local_now(),
            samples: Vec::new(),
        }
    }

    pub(crate) fn record(
        &mut self,
        category: &str,
        fields: Vec<(String, String)>,
        elapsed_ms: f64,
    ) {
        let operation = operation_name(category, &fields);
        let result = fields
            .iter()
            .find(|(key, _)| key == "result")
            .map(|(_, value)| value.clone());
        self.samples.push(TimingSample {
            operation,
            elapsed_ms,
            result,
            fields,
        });
    }

    pub(super) fn write_report(
        &mut self,
        debug_path: &Path,
    ) -> Result<(), super::DiagnosticsError> {
        let end_wall = local_now();
        let run_duration_ms = self.start_instant.elapsed().as_secs_f64() * 1000.0;
        let mut file = create_output_file(&self.path, false, true).map_err(|e| {
            super::DiagnosticsError::Io {
                context: format!("failed to create timings report at {}", self.path.display()),
                source: e,
            }
        })?;

        writeln!(file, "Adamantine Chat Timings Report")?;
        writeln!(file, "Generated: {}", format_timestamp(end_wall))?;
        writeln!(file, "Run started: {}", format_timestamp(self.start_wall))?;
        writeln!(file, "Run ended: {}", format_timestamp(end_wall))?;
        writeln!(file, "Run mode: {}", self.run_mode)?;
        writeln!(file, "Run duration ms: {:.3}", run_duration_ms)?;
        writeln!(file, "Debug log: {}", debug_path.display())?;
        writeln!(file, "Sample count: {}", self.samples.len())?;
        writeln!(file)?;

        if self.samples.is_empty() {
            writeln!(file, "No timing samples were recorded.")?;
            return Ok(());
        }

        let mut aggregates = std::collections::BTreeMap::<String, TimingAggregate>::new();
        for sample in &self.samples {
            let aggregate = aggregates.entry(sample.operation.clone()).or_default();
            aggregate.count += 1;
            aggregate.total_ms += sample.elapsed_ms;
            aggregate.max_ms = aggregate.max_ms.max(sample.elapsed_ms);
            match sample.result.as_deref() {
                Some("ok") => aggregate.ok_count += 1,
                Some("error") => aggregate.error_count += 1,
                _ => {}
            }
        }

        let mut rows: Vec<(String, TimingAggregate)> = aggregates.into_iter().collect();
        rows.sort_by(|left, right| {
            right
                .1
                .total_ms
                .total_cmp(&left.1.total_ms)
                .then_with(|| left.0.cmp(&right.0))
        });

        writeln!(file, "Summary")?;
        writeln!(
            file,
            "{:<44} {:>7} {:>5} {:>7} {:>12} {:>12} {:>12}",
            "operation", "count", "ok", "error", "total_ms", "avg_ms", "max_ms"
        )?;
        for (operation, aggregate) in &rows {
            let avg = aggregate.total_ms / aggregate.count as f64;
            writeln!(
                file,
                "{:<44.44} {:>7} {:>5} {:>7} {:>12.3} {:>12.3} {:>12.3}",
                operation,
                aggregate.count,
                aggregate.ok_count,
                aggregate.error_count,
                aggregate.total_ms,
                avg,
                aggregate.max_ms,
            )?;
        }

        let mut slowest: Vec<&TimingSample> = self.samples.iter().collect();
        slowest.sort_by(|l, r| r.elapsed_ms.total_cmp(&l.elapsed_ms));

        writeln!(file)?;
        writeln!(file, "Slowest Samples")?;
        for (i, sample) in slowest.into_iter().take(25).enumerate() {
            writeln!(
                file,
                "{}. {:.3} ms | {}",
                i + 1,
                sample.elapsed_ms,
                sample.operation
            )?;
            let detail = build_kv(&sample.fields);
            if !detail.is_empty() {
                writeln!(file, "   {}", detail)?;
            }
        }
        Ok(())
    }
}

pub(super) struct TimingLayer {
    collector: Arc<Mutex<TimingCollector>>,
}

impl TimingLayer {
    pub(super) fn new(collector: Arc<Mutex<TimingCollector>>) -> Self {
        Self { collector }
    }
}

struct SpanTiming {
    opened_at: Instant,
    category: String,
    fields: Vec<(String, String)>,
}

impl<S> Layer<S> for TimingLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: LayerContext<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        let mut visitor = FieldVisitor::default();
        attrs.record(&mut visitor);
        span.extensions_mut().insert(SpanTiming {
            opened_at: Instant::now(),
            category: attrs.metadata().name().to_owned(),
            fields: visitor.fields,
        });
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: LayerContext<'_, S>) {
        let Some(span) = ctx.span(id) else { return };
        let mut extensions = span.extensions_mut();
        let Some(timing) = extensions.get_mut::<SpanTiming>() else {
            return;
        };
        let mut visitor = FieldVisitor::default();
        values.record(&mut visitor);
        for (key, value) in visitor.fields {
            timing.fields.retain(|(earlier, _)| *earlier != key);
            timing.fields.push((key, value));
        }
    }

    fn on_close(&self, id: Id, ctx: LayerContext<'_, S>) {
        let Some(span) = ctx.span(&id) else { return };
        let Some(timing) = span.extensions_mut().remove::<SpanTiming>() else {
            return;
        };
        let elapsed_ms = timing.opened_at.elapsed().as_secs_f64() * 1000.0;
        let Ok(mut collector) = self.collector.lock() else {
            return;
        };
        collector.record(&timing.category, timing.fields, elapsed_ms);
    }
}

fn operation_name(category: &str, fields: &[(String, String)]) -> String {
    let mut selected = Vec::new();
    for key in ["phase", "name", "label", "kind", "mode"] {
        if let Some((_, value)) = fields.iter().find(|(name, _)| name == key) {
            selected.push(format!("{key}={value}"));
        }
    }
    if selected.is_empty() {
        category.to_owned()
    } else {
        format!("{category} {}", selected.join(" "))
    }
}

fn build_kv(fields: &[(String, String)]) -> String {
    let mut out = String::new();
    for (key, value) in fields {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(value);
    }
    out
}

fn format_timestamp(ts: time::OffsetDateTime) -> String {
    ts.format(format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3] [offset_hour sign:mandatory]:[offset_minute]"
    ))
    .unwrap_or_else(|_| DEFAULT_TIMESTAMP.to_owned())
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    #[test]
    fn operation_name_appends_phase_field() {
        let fields = vec![("phase".to_owned(), "bar".to_owned())];
        assert_eq!(operation_name("status", &fields), "status phase=bar");
    }

    #[test]
    fn operation_name_falls_back_to_category_when_no_selected_fields() {
        let fields = vec![("message_count".to_owned(), "14".to_owned())];
        assert_eq!(operation_name("chat", &fields), "chat");
    }

    /// The report on the spans `run` opens and closes.
    fn report_of(run: impl FnOnce()) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("timings.log");
        let collector = Arc::new(Mutex::new(TimingCollector::new(path.clone(), "test")));
        let layer = TimingLayer::new(Arc::clone(&collector));
        tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), run);
        collector
            .lock()
            .unwrap()
            .write_report(Path::new("debug.log"))
            .unwrap();
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn a_field_filled_in_after_its_span_opened_is_reported_with_its_last_value() {
        let report = report_of(|| {
            let span = tracing::info_span!("import", kind = tracing::field::Empty);
            span.record("kind", "unknown");
            span.record("kind", "card");
        });

        assert!(report.contains("\n   kind=card\n"), "{report}");
    }

    #[test]
    fn the_summary_counts_successes_and_failures_apart() {
        fn timed(outcome: std::io::Result<()>) -> std::io::Result<()> {
            adamantine_core::timed_result!(tracing::Level::INFO, "save", ; { outcome })
        }
        let report = report_of(|| {
            timed(Ok(())).unwrap();
            timed(Ok(())).unwrap();
            timed(Err(std::io::Error::other("disk full"))).unwrap_err();
        });

        let row = report
            .lines()
            .find(|line| line.starts_with("save "))
            .unwrap();
        let counts: Vec<_> = row.split_whitespace().skip(1).take(3).collect();
        assert_eq!(counts, ["3", "2", "1"], "count, ok and error of {row:?}");
    }
}
