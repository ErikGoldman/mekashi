//! Iceberg keeps its lists of files in Avro files, whose schemas have the numbers of the fields.

use std::collections::HashMap;

use apache_avro::types::Value;
use apache_avro::{AvroResult, Codec, DeflateSettings, Reader, Schema, Writer, from_value};
use serde::Serialize;
use serde::de::DeserializeOwned;
use siem_contracts::Result;

use crate::errors::permanent;

pub fn write<T: Serialize>(
    schema: &Schema,
    notes: &[(&str, String)],
    rows: &[T],
) -> Result<Vec<u8>> {
    let notes: HashMap<String, Value> = notes
        .iter()
        .map(|(name, text)| ((*name).to_owned(), Value::Bytes(text.clone().into_bytes())))
        .collect();
    let write = || {
        let mut writer = Writer::builder()
            .schema(schema)
            .writer(Vec::new())
            .codec(Codec::Deflate(DeflateSettings::default()))
            .user_metadata(notes)
            .build()?;
        writer.extend_ser(rows)?;
        writer.into_inner()
    };
    write().map_err(|error: apache_avro::Error| permanent(format!("an Avro file: {error}")))
}

pub fn read<T: DeserializeOwned>(file: &[u8], name: &str) -> Result<Vec<T>> {
    // Without the step in between, the names of the records would have to be the same in every library.
    let read = |row: AvroResult<Value>| from_value(&row?);
    let rows = Reader::new(file).and_then(|reader| reader.map(read).collect());
    rows.map_err(|error| permanent(format!("{name}: {error}")))
}
