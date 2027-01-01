use std::collections::HashMap;
use std::sync::Arc;

use siem_contracts::table_parts::TablePart;
use tokio::sync::Mutex;

/// A table can have only one commit at a time. Those in one process take turns, because otherwise somebody who needs long
/// would always lose to somebody who is fast. Another process can still be faster, and then a commit has a conflict.
#[derive(Clone, Default)]
pub struct TableTurns(Arc<std::sync::Mutex<HashMap<TablePart, Arc<Mutex<()>>>>>);

impl TableTurns {
    pub(crate) fn of(&self, table: TablePart) -> Arc<Mutex<()>> {
        let mut turns = self.0.lock().unwrap();
        turns.entry(table).or_default().clone()
    }
}
