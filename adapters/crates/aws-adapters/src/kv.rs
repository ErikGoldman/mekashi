use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use aws_sdk_dynamodb::Client;
use aws_sdk_dynamodb::config::retry::RetryConfig;
use aws_sdk_dynamodb::types::{AttributeValue, KeysAndAttributes, ReturnValue};
use futures::{StreamExt, stream};
use siem_contracts::interfaces::{
    Clock, GroupCounts, Kv, KvKey, KvPage, KvRecord, RunningCounts, require_small_value,
};
use siem_contracts::{ErrorKind, InterfaceError, Result, Timestamp};
use uuid::Uuid;

use crate::errors::interface_error;
use crate::{page_size, permanent};

const MAX_PAGE: i32 = 1_000;
/// DynamoDB takes no more keys in one read.
const KEYS_PER_READ: usize = 100;
const READS_AT_ONCE: usize = 20;

const PARTITION: &str = "partition";
const SORT: &str = "sort";
const VALUE: &str = "value";
const VERSION: &str = "version";
/// In milliseconds. A record is gone from then on.
const EXPIRES_AT: &str = "expires_at";
/// In seconds. The table's time-to-live setting names it. DynamoDB removes the record days later.
const REMOVE_AT: &str = "remove_at";

const COUNTING: &str = "counting";
const COMPLETING: &str = "completing";
const REPORTS: &str = "reports";

const IS_LIVE: &str = "(attribute_not_exists(#expires_at) OR #expires_at > :now)";

type Item = HashMap<String, AttributeValue>;

/// The table has the text keys `partition` and `sort`.
pub struct DynamoKv {
    pub client: Client,
    pub table: String,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl Kv for DynamoKv {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        key.require_valid()?;
        let found = self
            .client
            .get_item()
            .table_name(&self.table)
            .set_key(Some(key_item(key)))
            .consistent_read(true)
            .send()
            .await
            .map_err(interface_error)?;
        found
            .item
            .and_then(|item| self.live_record(&item).transpose())
            .unwrap_or_else(|| Err(InterfaceError::new(ErrorKind::NotFound, name(key))))
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        let nobody_has_it = format!("attribute_not_exists(#partition) OR NOT {IS_LIVE}");
        let names = [("#partition", PARTITION)];
        self.write_if(
            &nobody_has_it,
            names.into(),
            [].into(),
            key,
            value,
            expires_at,
        )
        .await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        let is_unchanged = format!("#version = :expected AND {IS_LIVE}");
        let names = [("#version", VERSION)];
        let values = [(":expected", text(expected_version))];
        self.write_if(
            &is_unchanged,
            names.into(),
            values.into(),
            key,
            value,
            expires_at,
        )
        .await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        let mut query = self
            .client
            .query()
            .table_name(&self.table)
            .expression_attribute_names("#partition", PARTITION)
            .expression_attribute_values(":partition", text(partition))
            .filter_expression(IS_LIVE)
            .expression_attribute_names("#expires_at", EXPIRES_AT)
            .expression_attribute_values(":now", number(self.now()?))
            .consistent_read(true)
            .limit(page_size(limit, MAX_PAGE)?)
            .set_exclusive_start_key(page.map(|last| {
                key_item(&KvKey {
                    partition: partition.to_owned(),
                    sort: last.to_owned(),
                })
            }));
        query = match sort_prefix {
            // DynamoDB refuses an empty prefix.
            "" => query.key_condition_expression("#partition = :partition"),
            _ => query
                .key_condition_expression("#partition = :partition AND begins_with(#sort, :prefix)")
                .expression_attribute_names("#sort", SORT)
                .expression_attribute_values(":prefix", text(sort_prefix)),
        };
        let found = query.send().await.map_err(interface_error)?;
        let records = found.items().iter().map(to_record).collect::<Result<_>>()?;
        let next_page = found
            .last_evaluated_key
            .map(|last| text_field(&last, SORT))
            .transpose()?;
        Ok(KvPage { records, next_page })
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        for key in keys {
            key.require_valid()?;
        }
        // DynamoDB refuses a read that names a key twice.
        let distinct: Vec<&KvKey> = keys.iter().collect::<HashSet<_>>().into_iter().collect();
        let reads = distinct
            .chunks(KEYS_PER_READ)
            .map(|keys| self.read_all(keys));
        let reads: Vec<_> = reads.collect();
        let mut reads = stream::iter(reads).buffer_unordered(READS_AT_ONCE);
        let mut found = HashMap::new();
        while let Some(items) = reads.next().await {
            for item in items? {
                if let Some(record) = self.live_record(&item)? {
                    found.insert(record.key.clone(), record);
                }
            }
        }
        Ok(keys.iter().map(|key| found.get(key).cloned()).collect())
    }
}

#[async_trait]
impl RunningCounts for DynamoKv {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        group.require_valid()?;
        let added = self
            .client
            .update_item()
            .table_name(&self.table)
            .set_key(Some(key_item(group)))
            .update_expression(format!(
                "SET {REMOVE_AT} = :remove_at \
                 ADD {COUNTING} :counting, {COMPLETING} :completing, {REPORTS} :reports"
            ))
            .expression_attribute_values(":remove_at", number(remove_at(unix_ms(keep_until)?)))
            .expression_attribute_values(":counting", count(more.counting))
            .expression_attribute_values(":completing", count(more.completing))
            .expression_attribute_values(":reports", count(more.reports))
            .return_values(ReturnValue::AllNew)
            .send()
            .await
            .map_err(interface_error)?;
        let item = added.attributes.unwrap_or_default();
        Ok(GroupCounts {
            counting: count_field(&item, COUNTING)?,
            completing: count_field(&item, COMPLETING)?,
            reports: count_field(&item, REPORTS)?,
        })
    }
}

impl DynamoKv {
    async fn write_if(
        &self,
        condition: &str,
        names: HashMap<&str, &str>,
        values: HashMap<&str, AttributeValue>,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        key.require_valid()?;
        require_small_value(value)?;
        let version = Uuid::new_v4().to_string();
        let mut item = key_item(key);
        item.insert(VALUE.into(), text(value));
        item.insert(VERSION.into(), text(&version));
        if let Some(expires_at) = expires_at {
            let expires_at = unix_ms(expires_at)?;
            item.insert(EXPIRES_AT.into(), number(expires_at));
            item.insert(REMOVE_AT.into(), number(remove_at(expires_at)));
        }
        let own = |(name, field): (&str, &str)| (name.to_owned(), field.to_owned());
        let names = names
            .into_iter()
            .chain([("#expires_at", EXPIRES_AT)])
            .map(own);
        let values = values.into_iter().chain([(":now", number(self.now()?))]);
        let without_retries =
            aws_sdk_dynamodb::Config::builder().retry_config(RetryConfig::disabled());
        self.client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(item))
            .condition_expression(condition)
            .set_expression_attribute_names(Some(names.collect()))
            .set_expression_attribute_values(Some(
                values
                    .map(|(name, value)| (name.to_owned(), value))
                    .collect(),
            ))
            .customize()
            .config_override(without_retries)
            .send()
            .await
            .map_err(interface_error)?;
        Ok(version)
    }

    /// One answer holds at most 16 MB. DynamoDB then says which keys it left out.
    async fn read_all(&self, keys: &[&KvKey]) -> Result<Vec<Item>> {
        let mut items = Vec::new();
        let mut left: Vec<Item> = keys.iter().map(|key| key_item(key)).collect();
        while !left.is_empty() {
            let asked = left.len();
            let request = KeysAndAttributes::builder()
                .set_keys(Some(left))
                .consistent_read(true)
                .build()
                .map_err(|error| permanent(error.to_string()))?;
            let answer = self
                .client
                .batch_get_item()
                .request_items(&self.table, request)
                .send()
                .await
                .map_err(interface_error)?;
            items.extend(
                answer
                    .responses
                    .into_iter()
                    .flatten()
                    .flat_map(|(_, items)| items),
            );
            left = answer
                .unprocessed_keys
                .into_iter()
                .flatten()
                .flat_map(|(_, request)| request.keys)
                .collect();
            if left.len() == asked {
                let message = "DynamoDB is too busy to read";
                return Err(InterfaceError::new(ErrorKind::Retryable, message));
            }
        }
        Ok(items)
    }

    fn live_record(&self, item: &Item) -> Result<Option<KvRecord>> {
        let expires_at = match item.get(EXPIRES_AT) {
            None => return to_record(item).map(Some),
            Some(value) => value.as_n().ok().and_then(|number| number.parse().ok()),
        };
        let expires_at: i64 = expires_at.ok_or_else(|| damaged(EXPIRES_AT))?;
        if expires_at <= self.now()? {
            return Ok(None);
        }
        to_record(item).map(Some)
    }

    fn now(&self) -> Result<i64> {
        unix_ms(&self.clock.now())
    }
}

fn unix_ms(time: &Timestamp) -> Result<i64> {
    time.unix_ms().map_err(|error| permanent(error.to_string()))
}

fn remove_at(expires_at_ms: i64) -> i64 {
    expires_at_ms.div_euclid(1_000) + 1
}

fn text(value: &str) -> AttributeValue {
    AttributeValue::S(value.to_owned())
}

fn number(value: i64) -> AttributeValue {
    AttributeValue::N(value.to_string())
}

fn count(value: u64) -> AttributeValue {
    AttributeValue::N(value.to_string())
}

fn key_item(key: &KvKey) -> Item {
    HashMap::from([
        (PARTITION.to_owned(), text(&key.partition)),
        (SORT.to_owned(), text(&key.sort)),
    ])
}

fn to_record(item: &Item) -> Result<KvRecord> {
    Ok(KvRecord {
        key: KvKey {
            partition: text_field(item, PARTITION)?,
            sort: text_field(item, SORT)?,
        },
        value: text_field(item, VALUE)?,
        version: text_field(item, VERSION)?,
    })
}

fn text_field(item: &Item, name: &str) -> Result<String> {
    item.get(name)
        .and_then(|value| value.as_s().ok())
        .cloned()
        .ok_or_else(|| damaged(name))
}

fn count_field(item: &Item, name: &str) -> Result<u64> {
    item.get(name)
        .and_then(|value| value.as_n().ok()?.parse().ok())
        .ok_or_else(|| damaged(name))
}

fn damaged(field: &str) -> InterfaceError {
    permanent(format!("a record has no valid {field}"))
}

fn name(key: &KvKey) -> String {
    format!("{}/{}", key.partition, key.sort)
}
