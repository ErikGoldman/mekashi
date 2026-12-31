use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use aws_config::SdkConfig;
use aws_sdk_glue::Client;
use aws_sdk_glue::types::{Column, StorageDescriptor, Table, TableInput};
use iceberg_tables::{
    Catalog, Nested, NewTable, Primitive, SchemaField, TableFiles, TablePlace, Type,
};
use siem_contracts::{ErrorKind, InterfaceError, Result};

use crate::errors::{has_code, interface_error};
use crate::{S3BlobStore, permanent};

pub(crate) const DATABASE: &str = "siem";
const LOCATION: &str = "metadata_location";
const PREVIOUS_LOCATION: &str = "previous_metadata_location";

/// The tables in a bucket. The deployment creates their database in Glue.
pub fn tables_in(config: &SdkConfig, bucket: &str) -> TablePlace {
    TablePlace {
        catalog: Arc::new(GlueCatalog::new(config)),
        files: TableFiles {
            blobs: Arc::new(S3BlobStore::new(config, bucket)),
            root: format!("s3://{bucket}/"),
        },
    }
}

/// The list of the Iceberg tables in AWS Glue, where Athena finds them too.
struct GlueCatalog {
    client: Client,
}

impl GlueCatalog {
    fn new(config: &SdkConfig) -> Self {
        let without_retries = aws_sdk_glue::config::Builder::from(config)
            .retry_config(aws_sdk_glue::config::retry::RetryConfig::disabled());
        Self {
            client: Client::from_conf(without_retries.build()),
        }
    }

    async fn table(&self, name: &str) -> Result<Option<Table>> {
        let request = self.client.get_table().database_name(DATABASE).name(name);
        match request.send().await {
            Ok(found) => Ok(found.table),
            Err(error) if has_code(&error, "EntityNotFoundException") => Ok(None),
            Err(error) => Err(interface_error(error)),
        }
    }
}

#[async_trait]
impl Catalog for GlueCatalog {
    async fn metadata_location(&self, table: &str) -> Result<Option<String>> {
        let Some(found) = self.table(table).await? else {
            return Ok(None);
        };
        let location = location_of(&found).map(str::to_owned);
        let location = location.ok_or_else(|| permanent(format!("{table} is no Iceberg table")))?;
        Ok(Some(location))
    }

    async fn create(&self, table: &NewTable<'_>) -> Result<()> {
        let columns = table.schema.fields.iter().map(glue_column);
        let storage = StorageDescriptor::builder()
            .set_columns(Some(columns.collect::<Result<_>>()?))
            .location(table.location)
            .build();
        let parameters = HashMap::from([
            ("table_type".to_owned(), "ICEBERG".to_owned()),
            (LOCATION.to_owned(), table.metadata_location.to_owned()),
        ]);
        let new = TableInput::builder()
            .name(table.name)
            .table_type("EXTERNAL_TABLE")
            .storage_descriptor(storage)
            .set_parameters(Some(parameters));
        let created = self
            .client
            .create_table()
            .database_name(DATABASE)
            .table_input(new.build().map_err(|error| permanent(error.to_string()))?)
            .send()
            .await;
        match created {
            Ok(_) => Ok(()),
            Err(error) if has_code(&error, "AlreadyExistsException") => Err(changed(table.name)),
            Err(error) => Err(interface_error(error)),
        }
    }

    async fn swap(&self, table: &str, old: &str, new: &str) -> Result<()> {
        let found = self.table(table).await?.ok_or_else(|| changed(table))?;
        if location_of(&found) != Some(old) {
            return Err(changed(table));
        }
        // Glue compares this number with the present one, so a change since the look above is refused.
        let version = found
            .version_id()
            .ok_or_else(|| permanent("Glue gives no version"))?;
        let updated = self
            .client
            .update_table()
            .database_name(DATABASE)
            .version_id(version)
            .skip_archive(true)
            .table_input(with_location(&found, old, new)?)
            .send()
            .await;
        match updated {
            Ok(_) => Ok(()),
            Err(error) if has_code(&error, "ConcurrentModificationException") => {
                Err(changed(table))
            }
            Err(error) => Err(interface_error(error)),
        }
    }
}

fn location_of(table: &Table) -> Option<&str> {
    table.parameters()?.get(LOCATION).map(String::as_str)
}

fn with_location(table: &Table, old: &str, new: &str) -> Result<TableInput> {
    let mut parameters = table.parameters().cloned().unwrap_or_default();
    parameters.insert(LOCATION.to_owned(), new.to_owned());
    parameters.insert(PREVIOUS_LOCATION.to_owned(), old.to_owned());
    let input = TableInput::builder()
        .name(table.name())
        .set_description(table.description().map(str::to_owned))
        .set_owner(table.owner().map(str::to_owned))
        .set_table_type(table.table_type().map(str::to_owned))
        .set_storage_descriptor(table.storage_descriptor().cloned())
        .set_parameters(Some(parameters));
    input.build().map_err(|error| permanent(error.to_string()))
}

fn changed(table: &str) -> InterfaceError {
    let message = format!("somebody else changed the table {table}");
    InterfaceError::new(ErrorKind::Conflict, message)
}

/// Athena reads the columns from the metadata file. These are for people and other programs.
fn glue_column(field: &SchemaField) -> Result<Column> {
    let column = Column::builder()
        .name(&field.name)
        .r#type(glue_type(&field.kind))
        .parameters("iceberg.field.id", field.id.to_string())
        .parameters("iceberg.field.optional", (!field.required).to_string())
        .parameters("iceberg.field.current", "true");
    column.build().map_err(|error| permanent(error.to_string()))
}

fn glue_type(kind: &Type) -> String {
    match kind {
        Type::Single(Primitive::Boolean) => "boolean".to_owned(),
        Type::Single(Primitive::Int) => "int".to_owned(),
        Type::Single(Primitive::Long) => "bigint".to_owned(),
        Type::Single(Primitive::Date) => "date".to_owned(),
        Type::Single(Primitive::Timestamptz) => "timestamp".to_owned(),
        Type::Single(Primitive::String) => "string".to_owned(),
        Type::Nested(Nested::List { element, .. }) => format!("array<{}>", glue_type(element)),
        Type::Nested(Nested::Struct { fields }) => {
            let fields = fields
                .iter()
                .map(|field| format!("{}:{}", field.name, glue_type(&field.kind)));
            format!("struct<{}>", fields.collect::<Vec<_>>().join(","))
        }
    }
}
