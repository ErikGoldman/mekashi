//! The columns of a table and how its files are partitioned, as Iceberg writes them down.

use std::collections::HashMap;
use std::sync::Arc;

use arrow::datatypes::{DataType, Field, Fields, SchemaRef, TimeUnit};
use parquet::arrow::PARQUET_FIELD_ID_META_KEY;
use serde::{Deserialize, Serialize};

/// The first partition field of a table has this number in every Iceberg library.
const FIRST_PARTITION_FIELD: i32 = 1000;

/// What a program says about a table that it wants to have.
#[derive(Clone, Debug)]
pub struct TableDefinition {
    pub name: String,
    pub columns: Vec<Column>,
    /// A column with times. Each file then has rows of one UTC day. `None` does not partition.
    pub day_of: Option<&'static str>,
    /// The rows of each file are in the order of these columns. Empty if their order does not matter.
    pub sorted_by: &'static [&'static str],
}

/// In which order the rows of a file are.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SortOrder {
    pub order_id: i32,
    pub fields: Vec<SortField>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SortField {
    pub source_id: i32,
    pub transform: String,
    pub direction: String,
    pub null_order: String,
}

impl SortOrder {
    /// The format wants the number 0 for no order, and only for that.
    pub fn by(columns: &[&SchemaField]) -> Self {
        let fields = columns.iter().map(|column| SortField {
            source_id: column.id,
            transform: "identity".to_owned(),
            direction: "asc".to_owned(),
            null_order: "nulls-first".to_owned(),
        });
        Self {
            order_id: i32::from(!columns.is_empty()),
            fields: fields.collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Column {
    pub name: &'static str,
    pub kind: ColumnKind,
    pub is_required: bool,
}

#[derive(Clone, Debug)]
pub enum ColumnKind {
    Single(Primitive),
    ListOf(Primitive),
    /// Each item has these fields.
    ListOfRecords(Vec<(&'static str, Primitive)>),
}

impl Column {
    pub fn required(name: &'static str, kind: ColumnKind) -> Self {
        Self {
            name,
            kind,
            is_required: true,
        }
    }

    pub fn optional(name: &'static str, kind: ColumnKind) -> Self {
        Self {
            is_required: false,
            ..Self::required(name, kind)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Primitive {
    Boolean,
    Int,
    Long,
    Date,
    /// Microseconds.
    Timestamptz,
    String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Schema {
    #[serde(rename = "type")]
    kind: StructTag,
    pub schema_id: i32,
    pub fields: Vec<SchemaField>,
    #[serde(default)]
    identifier_field_ids: Vec<i32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SchemaField {
    pub id: i32,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Type,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Type {
    Single(Primitive),
    Nested(Nested),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Nested {
    #[serde(rename_all = "kebab-case")]
    List {
        element_id: i32,
        element: Box<Type>,
        element_required: bool,
    },
    Struct {
        fields: Vec<SchemaField>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StructTag {
    Struct,
}

impl Schema {
    /// Numbers the columns first, and then what is inside them.
    pub fn new(columns: &[Column]) -> Self {
        let mut last_id = i32::try_from(columns.len()).expect("a table has few columns");
        let mut next_id = || {
            last_id += 1;
            last_id
        };
        let fields = (1..).zip(columns).map(|(id, column)| SchemaField {
            id,
            name: column.name.to_owned(),
            kind: Type::new(&column.kind, &mut next_id),
            required: column.is_required,
        });
        Self {
            kind: StructTag::Struct,
            schema_id: 0,
            fields: fields.collect(),
            identifier_field_ids: Vec::new(),
        }
    }

    pub fn field(&self, name: &str) -> Option<&SchemaField> {
        self.fields.iter().find(|field| field.name == name)
    }

    pub fn last_column_id(&self) -> i32 {
        let ids = self.fields.iter().flat_map(|field| {
            let mut ids = vec![field.id];
            field.kind.collect_ids(&mut ids);
            ids
        });
        ids.max().unwrap_or(0)
    }

    /// The columns have their Iceberg numbers in the metadata, and Parquet files keep these.
    pub fn arrow(&self) -> SchemaRef {
        let fields: Vec<Field> = self.fields.iter().map(SchemaField::arrow).collect();
        Arc::new(arrow::datatypes::Schema::new(fields))
    }
}

impl Type {
    fn new(kind: &ColumnKind, next_id: &mut impl FnMut() -> i32) -> Self {
        let (element_id, element) = match kind {
            ColumnKind::Single(primitive) => return Self::Single(*primitive),
            ColumnKind::ListOf(primitive) => (next_id(), Self::Single(*primitive)),
            ColumnKind::ListOfRecords(fields) => {
                let element_id = next_id();
                let fields = fields.iter().map(|(name, primitive)| SchemaField {
                    id: next_id(),
                    name: (*name).to_owned(),
                    kind: Self::Single(*primitive),
                    required: true,
                });
                let fields = fields.collect();
                (element_id, Self::Nested(Nested::Struct { fields }))
            }
        };
        Self::Nested(Nested::List {
            element_id,
            element: Box::new(element),
            element_required: true,
        })
    }

    fn collect_ids(&self, ids: &mut Vec<i32>) {
        match self {
            Self::Single(_) => {}
            Self::Nested(Nested::List {
                element_id,
                element,
                ..
            }) => {
                ids.push(*element_id);
                element.collect_ids(ids);
            }
            Self::Nested(Nested::Struct { fields }) => {
                for field in fields {
                    ids.push(field.id);
                    field.kind.collect_ids(ids);
                }
            }
        }
    }

    fn arrow(&self) -> DataType {
        match self {
            Self::Single(primitive) => primitive.arrow(),
            Self::Nested(Nested::List {
                element_id,
                element,
                element_required,
            }) => {
                let element = numbered("element", element, *element_required, *element_id);
                DataType::List(Arc::new(element))
            }
            Self::Nested(Nested::Struct { fields }) => {
                DataType::Struct(fields.iter().map(SchemaField::arrow).collect::<Fields>())
            }
        }
    }

    /// The name of the type in SQL.
    pub fn sql(&self) -> String {
        match self {
            Self::Single(primitive) => primitive.sql().to_owned(),
            Self::Nested(Nested::List { element, .. }) => format!("{}[]", element.sql()),
            Self::Nested(Nested::Struct { fields }) => {
                let fields = fields
                    .iter()
                    .map(|field| format!("\"{}\" {}", field.name, field.kind.sql()));
                format!("STRUCT({})", fields.collect::<Vec<_>>().join(", "))
            }
        }
    }
}

impl Primitive {
    fn arrow(self) -> DataType {
        match self {
            Self::Boolean => DataType::Boolean,
            Self::Int => DataType::Int32,
            Self::Long => DataType::Int64,
            Self::Date => DataType::Date32,
            Self::Timestamptz => DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            Self::String => DataType::Utf8,
        }
    }

    fn sql(self) -> &'static str {
        match self {
            Self::Boolean => "BOOLEAN",
            Self::Int => "INTEGER",
            Self::Long => "BIGINT",
            Self::Date => "DATE",
            Self::Timestamptz => "TIMESTAMPTZ",
            Self::String => "VARCHAR",
        }
    }
}

impl SchemaField {
    fn arrow(&self) -> Field {
        numbered(&self.name, &self.kind, self.required, self.id)
    }
}

fn numbered(name: &str, kind: &Type, is_required: bool, id: i32) -> Field {
    let number = HashMap::from([(PARQUET_FIELD_ID_META_KEY.to_owned(), id.to_string())]);
    Field::new(name, kind.arrow(), !is_required).with_metadata(number)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct PartitionSpec {
    pub spec_id: i32,
    pub fields: Vec<PartitionField>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct PartitionField {
    pub source_id: i32,
    pub field_id: i32,
    pub transform: String,
    pub name: String,
}

impl PartitionSpec {
    pub fn unpartitioned() -> Self {
        Self {
            spec_id: 0,
            fields: Vec::new(),
        }
    }

    pub fn by_day(column: &SchemaField) -> Self {
        let field = PartitionField {
            source_id: column.id,
            field_id: FIRST_PARTITION_FIELD,
            transform: "day".to_owned(),
            name: format!("{}_day", column.name),
        };
        Self {
            spec_id: 0,
            fields: vec![field],
        }
    }

    pub fn last_field_id(&self) -> i32 {
        let last = self.fields.last();
        last.map_or(FIRST_PARTITION_FIELD - 1, |field| field.field_id)
    }
}
