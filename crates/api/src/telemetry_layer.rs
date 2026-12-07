use chrono::Utc;
use serde::Serialize;
use std::fmt::Write as _;
use tokio::sync::broadcast;
use tracing::{field::{Field, Visit}, Event, Subscriber};
use tracing_subscriber::{layer::Context, Layer};

#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
    pub timestamp: String,
    pub level: String,
    pub target: String,
    pub fields: String,
}

pub struct BroadcastLayer { sender: broadcast::Sender<LogEvent> }
impl BroadcastLayer {
    pub fn new(sender: broadcast::Sender<LogEvent>) -> Self { Self { sender } }
}

#[derive(Default)]
struct FieldVisitor { output: String }
impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if !self.output.is_empty() { self.output.push_str(", "); }
        let _ = write!(&mut self.output, "{}={:?}", field.name(), value);
    }
}

impl<S: Subscriber> Layer<S> for BroadcastLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        let item = LogEvent {
            timestamp: Utc::now().to_rfc3339(),
            level: metadata.level().to_string(),
            target: metadata.target().to_owned(),
            fields: visitor.output,
        };
        // A full channel drops this copy of the log event rather than blocking the caller.
        let _ = self.sender.send(item);
    }
}
