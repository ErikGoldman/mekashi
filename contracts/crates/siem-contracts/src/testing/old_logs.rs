use crate::interfaces::Kv;
use crate::kv_keys;
use crate::settings::{default_event_times, save_record};

/// The logs in fixtures have fixed times, and a real clock goes on. Without this, all of them would be too old.
/// `ParserPromoter::apply_settings` must follow.
pub async fn accept_old_logs(kv: &dyn Kv) {
    const TEN_YEARS_IN_HOURS: u64 = 87_600;
    let mut times = default_event_times();
    times.max_hours_late = TEN_YEARS_IN_HOURS.try_into().unwrap();
    let key = kv_keys::event_times(&times.scope);
    save_record(kv, &key, &times).await.unwrap();
}
