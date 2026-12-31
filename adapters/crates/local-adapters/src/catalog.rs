use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use iceberg_tables::{Catalog, NewTable, TableFiles, TablePlace};
use rusqlite::{Connection, OptionalExtension, params};
use siem_contracts::{ErrorKind, InterfaceError, Result};

use crate::database::interface_error;
use crate::{LocalBlobStore, blocking};

/// As PyIceberg creates them, so that it can open the same catalog.
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS iceberg_tables (
        catalog_name VARCHAR(255) NOT NULL,
        table_namespace VARCHAR(255) NOT NULL,
        table_name VARCHAR(255) NOT NULL,
        metadata_location VARCHAR(1000),
        previous_metadata_location VARCHAR(1000),
        iceberg_type VARCHAR(5),
        PRIMARY KEY (catalog_name, table_namespace, table_name)
    );
    CREATE TABLE IF NOT EXISTS iceberg_namespace_properties (
        catalog_name VARCHAR(255) NOT NULL,
        namespace VARCHAR(255) NOT NULL,
        property_key VARCHAR(255) NOT NULL,
        property_value VARCHAR(1000) NOT NULL,
        PRIMARY KEY (catalog_name, namespace, property_key)
    );
    INSERT OR IGNORE INTO iceberg_namespace_properties VALUES ('local', 'siem', 'exists', 'true');
";

const THE_TABLE: &str = "catalog_name = 'local' AND table_namespace = 'siem' AND table_name = ?1";

/// The tables in a folder, which is created if needed.
pub fn tables_in(folder: &Path) -> Result<TablePlace> {
    let blobs = LocalBlobStore::open(folder)?;
    let catalog = SqliteCatalog::open(&folder.join("catalog.db"))?;
    // Iceberg names files by their full addresses.
    let folder = folder.canonicalize().map_err(|error| {
        let message = format!("{}: {error}", folder.display());
        InterfaceError::new(ErrorKind::Permanent, message)
    })?;
    Ok(TablePlace {
        catalog: Arc::new(catalog),
        files: TableFiles {
            blobs: Arc::new(blobs),
            root: format!("file://{}/", folder.display()),
        },
    })
}

/// The list of the Iceberg tables on this machine, in an SQLite file. Several processes can use it.
struct SqliteCatalog {
    connection: Arc<Mutex<Connection>>,
}

impl SqliteCatalog {
    fn open(file: &Path) -> Result<Self> {
        let connect = || {
            let connection = Connection::open(file)?;
            connection.busy_timeout(Duration::from_secs(10))?;
            connection.pragma_update(None, "synchronous", "FULL")?;
            connection.execute_batch(SCHEMA)?;
            Ok(connection)
        };
        Ok(Self {
            connection: Arc::new(Mutex::new(connect().map_err(interface_error)?)),
        })
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T> {
        let connection = self.connection.clone();
        blocking(move || work(&connection.lock().unwrap()).map_err(interface_error)).await
    }
}

#[async_trait]
impl Catalog for SqliteCatalog {
    async fn metadata_location(&self, table: &str) -> Result<Option<String>> {
        let table = table.to_owned();
        self.run(move |connection| {
            let statement =
                format!("SELECT metadata_location FROM iceberg_tables WHERE {THE_TABLE}");
            let row = connection.query_row(&statement, [table], |row| row.get(0));
            row.optional()
        })
        .await
    }

    async fn create(&self, table: &NewTable<'_>) -> Result<()> {
        let (name, location) = (table.name.to_owned(), table.metadata_location.to_owned());
        let created = self.run(move |connection| {
            let statement =
                "INSERT OR IGNORE INTO iceberg_tables VALUES ('local', 'siem', ?1, ?2, NULL, 'TABLE')";
            connection.execute(statement, [name, location])
        });
        changed_one(created.await?, table.name)
    }

    async fn swap(&self, table: &str, old: &str, new: &str) -> Result<()> {
        let (name, old, new) = (table.to_owned(), old.to_owned(), new.to_owned());
        let swapped = self.run(move |connection| {
            let statement = format!(
                "UPDATE iceberg_tables SET metadata_location = ?3, previous_metadata_location = ?2
                 WHERE {THE_TABLE} AND metadata_location = ?2"
            );
            connection.execute(&statement, params![name, old, new])
        });
        changed_one(swapped.await?, table)
    }
}

fn changed_one(rows: usize, table: &str) -> Result<()> {
    if rows == 1 {
        return Ok(());
    }
    let message = format!("somebody else changed the table {table}");
    Err(InterfaceError::new(ErrorKind::Conflict, message))
}
