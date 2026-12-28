use async_trait::async_trait;
use rusqlite::{OptionalExtension, params};
use siem_contracts::interfaces::Secrets;
use siem_contracts::{ErrorKind, InterfaceError, Result};

use crate::database::{LocalDatabase, interface_error};

/// Keeps secrets as plain text in the local database. Use it for test credentials only.
pub struct LocalSecrets {
    pub database: LocalDatabase,
}

impl LocalSecrets {
    pub async fn put(&self, name: &str, value: &str) -> Result<()> {
        let (name, value) = (name.to_owned(), value.to_owned());
        self.database
            .transact(move |transaction, _| {
                transaction
                    .execute(
                        "INSERT INTO secret (name, value) VALUES (?1, ?2)
                         ON CONFLICT DO UPDATE SET value = excluded.value",
                        params![name, value],
                    )
                    .map(|_| ())
                    .map_err(interface_error)
            })
            .await
    }
}

#[async_trait]
impl Secrets for LocalSecrets {
    async fn get(&self, name: &str) -> Result<String> {
        let name = name.to_owned();
        self.database
            .transact(move |transaction, _| {
                transaction
                    .query_row("SELECT value FROM secret WHERE name = ?1", [&name], |row| {
                        row.get(0)
                    })
                    .optional()
                    .map_err(interface_error)?
                    .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, name))
            })
            .await
    }
}
