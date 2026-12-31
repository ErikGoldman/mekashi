use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use iceberg_tables::TablePlace;
use local_adapters::LocalBlobStore;
use siem_contracts::interfaces::BlobStore;
use tempfile::TempDir;
use tokio::process::Command;

use crate::support::Place;

pub struct LocalPlace(TempDir);

impl LocalPlace {
    pub fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    pub fn folder(&self) -> &Path {
        self.0.path()
    }
}

#[async_trait]
impl Place for LocalPlace {
    async fn tables(&self) -> TablePlace {
        local_adapters::tables_in(self.folder()).unwrap()
    }

    fn blobs(&self) -> Arc<dyn BlobStore> {
        Arc::new(LocalBlobStore::open(&self.folder().join("blobs")).unwrap())
    }

    fn show_to(&self, checker: &mut Command) {
        checker.arg("local").arg(self.folder());
    }
}
