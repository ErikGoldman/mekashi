use std::collections::HashMap;

use async_trait::async_trait;
use futures::future::join_all;
use siem_contracts::decisions::Destination;
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::{TableName, TidiedFiles};

use crate::Stores;

/// Puts tidied files in the place of others, as many as it can get in one commit. Nobody misses those that come too late,
/// so a message is done as soon as the table was asked.
pub struct TidyCommitter {
    pub stores: Stores,
}

#[async_trait]
impl Handler for TidyCommitter {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut destinations = vec![Destination::DeadLetter; messages.len()];
        let mut by_table: HashMap<TableName, (Vec<usize>, Vec<TidiedFiles>)> = HashMap::new();
        for (position, message) in messages.iter().enumerate() {
            match serde_json::from_str::<TidiedFiles>(&message.body) {
                Ok(files) => {
                    let (positions, all) = by_table.entry(files.table).or_default();
                    positions.push(position);
                    all.push(files);
                }
                Err(error) => tracing::error!(%error, "a message has no tidied files"),
            }
        }
        let commits = by_table
            .into_iter()
            .map(async |(table, (positions, files))| (positions, self.commit(table, &files).await));
        for (positions, destination) in join_all(commits).await {
            for position in positions {
                destinations[position] = destination.clone();
            }
        }
        Disposition::from_destinations(messages, &destinations)
    }
}

impl TidyCommitter {
    async fn commit(&self, table: TableName, files: &[TidiedFiles]) -> Destination {
        let _turn = self.stores.turns.of(table).lock_owned().await;
        match self.stores.tables.swap_files(table, files).await {
            Ok(()) => Destination::Succeeded,
            Err(error) => {
                tracing::warn!(%error, %table, "tidied files did not get into the table");
                Destination::Retry
            }
        }
    }
}
