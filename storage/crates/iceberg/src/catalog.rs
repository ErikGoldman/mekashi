use async_trait::async_trait;
use siem_contracts::Result;

use crate::schema::Schema;

/// Knows which metadata file each table has now. That is the only thing about a table that ever changes in place.
#[async_trait]
pub trait Catalog: Send + Sync {
    /// The location of the metadata file, or None if there is no such table.
    async fn metadata_location(&self, table: &str) -> Result<Option<String>>;

    /// Returns `conflict` if the table exists.
    async fn create(&self, table: &NewTable<'_>) -> Result<()>;

    /// Puts `new` in the place of `old`. Returns `conflict`, and changes nothing, if the table does not have `old` any
    /// more. After any other error it may have happened.
    async fn swap(&self, table: &str, old: &str, new: &str) -> Result<()>;
}

#[derive(Clone, Copy, Debug)]
pub struct NewTable<'a> {
    pub name: &'a str,
    /// The folder with its files.
    pub location: &'a str,
    pub metadata_location: &'a str,
    pub schema: &'a Schema,
}
