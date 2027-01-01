use std::path::Path;

use async_trait::async_trait;
use iceberg_tables::TablePlace;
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

    fn show_to(&self, checker: &mut Command) {
        checker.arg("local").arg(self.folder());
    }
}
