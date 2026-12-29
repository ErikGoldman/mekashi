use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Batching, StageProgram};
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, Message, Queue};

use crate::batch_services::BatchServices;

/// Moves logs from the endpoint's queue into raw objects.
///
/// The proved program `core/batcher` runs the stage. It decides what goes into which object, takes the
/// steps in order, and says what became of each message. [`BatchServices`] carries the steps out.
pub struct Batcher {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    /// Receives a [`RawObjectRef`](siem_contracts::RawObjectRef) for every raw object. Read by
    /// Parsers.
    pub announcements: Arc<dyn Queue>,
    /// Receives a [`StageStat`](siem_contracts::StageStat) for every raw object. Read by Storage.
    pub stats: Arc<dyn Queue>,
    pub program: Arc<dyn StageProgram<Batching>>,
}

#[async_trait]
impl Handler for Batcher {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = BatchServices::new(self, messages);
        run_stage(&*self.program, &mut services, messages).await
    }
}
