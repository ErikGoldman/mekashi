use std::time::{SystemTime, UNIX_EPOCH};

use siem_contracts::Timestamp;
use siem_contracts::interfaces::Clock;

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let since_1970 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock is set to a time after 1970");
        let unix_ms = i64::try_from(since_1970.as_millis()).expect("a time before the year 10000");
        Timestamp::from_unix_ms(unix_ms).expect("a time before the year 10000")
    }
}
