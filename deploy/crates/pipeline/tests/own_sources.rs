use std::sync::Arc;

use pipeline::add_source;
use siem_contracts::SystemClock;
use siem_contracts::own_logs::OwnSource;
use siem_contracts::testing::MemoryKv;

/// Otherwise somebody could make up what people did here.
#[tokio::test]
async fn nobody_outside_can_send_as_this_system_itself() {
    let kv = MemoryKv::new(Arc::new(SystemClock));
    for source in OwnSource::ALL {
        let name = "a name".parse().unwrap();
        let added = add_source(&kv, source.id(), name, "a-credential").await;
        added.unwrap_err();
    }
    let name = "a name".parse().unwrap();
    let other = "mekashi".parse().unwrap();
    add_source(&kv, other, name, "a-credential").await.unwrap();
}
