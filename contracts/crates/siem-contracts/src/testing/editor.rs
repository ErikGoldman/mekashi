use std::sync::atomic::{AtomicU64, Ordering};

use crate::SettingEditor;
use crate::interfaces::{Clock, Kv};

/// For a test that is not about who changes a setting.
pub fn test_editor<'a>(kv: &'a dyn Kv, clock: &'a dyn Clock) -> SettingEditor<'a> {
    static TRACES: AtomicU64 = AtomicU64::new(0);
    let trace = TRACES.fetch_add(1, Ordering::Relaxed);
    SettingEditor {
        kv,
        clock,
        user: "a test".parse().expect("it is not empty"),
        trace_id: format!("{trace:032x}").parse().expect("32 hex digits"),
    }
}
