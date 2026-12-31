use async_trait::async_trait;
use rusqlite::{OptionalExtension, Row, Transaction, params};
use siem_contracts::interfaces::{
    GroupCounts, Kv, KvKey, KvPage, KvRecord, RunningCounts, require_small_value,
};
use siem_contracts::{ErrorKind, InterfaceError, Result, Timestamp};
use uuid::Uuid;

use crate::database::{LocalDatabase, interface_error, unix_ms};
use crate::require_positive_limit;

/// An expired record stays in the table until it is replaced, but no operation sees it.
pub struct LocalKv {
    pub database: LocalDatabase,
}

#[async_trait]
impl Kv for LocalKv {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        key.require_valid()?;
        let key = key.clone();
        self.database
            .transact(move |transaction, now| {
                find(transaction, &key, now)?
                    .ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, name(&key)))
            })
            .await
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        key.require_valid()?;
        require_small_value(value)?;
        let expires_at = expires_at.map(unix_ms).transpose()?;
        let (key, value) = (key.clone(), value.to_owned());
        self.database
            .transact(move |transaction, now| {
                let version = Uuid::new_v4().to_string();
                let written = transaction
                    .execute(
                        "INSERT INTO kv (partition, sort, value, version, expires_at)
                         VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT DO UPDATE SET
                             value = excluded.value,
                             version = excluded.version,
                             expires_at = excluded.expires_at
                         WHERE kv.expires_at <= ?6",
                        params![key.partition, key.sort, value, version, expires_at, now],
                    )
                    .map_err(interface_error)?;
                version_if(written, version, &key)
            })
            .await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        key.require_valid()?;
        require_small_value(value)?;
        let expires_at = expires_at.map(unix_ms).transpose()?;
        let (key, value) = (key.clone(), value.to_owned());
        let expected_version = expected_version.to_owned();
        self.database
            .transact(move |transaction, now| {
                let version = Uuid::new_v4().to_string();
                let written = transaction
                    .execute(
                        "UPDATE kv SET value = ?1, version = ?2, expires_at = ?3
                         WHERE partition = ?4 AND sort = ?5 AND version = ?6
                             AND (expires_at IS NULL OR expires_at > ?7)",
                        params![
                            value,
                            version,
                            expires_at,
                            key.partition,
                            key.sort,
                            expected_version,
                            now
                        ],
                    )
                    .map_err(interface_error)?;
                version_if(written, version, &key)
            })
            .await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        require_positive_limit(limit)?;
        let (partition, sort_prefix) = (partition.to_owned(), sort_prefix.to_owned());
        let after = page.map(str::to_owned);
        let mut records = self
            .database
            .transact(move |transaction, now| {
                let one_more = i64::try_from(limit).unwrap_or(i64::MAX).saturating_add(1);
                transaction
                    .prepare_cached(
                        "SELECT partition, sort, value, version FROM kv
                         WHERE partition = ?1 AND sort >= ?2
                             AND substr(sort, 1, length(?2)) = ?2
                             AND (?3 IS NULL OR sort > ?3)
                             AND (expires_at IS NULL OR expires_at > ?4)
                         ORDER BY sort LIMIT ?5",
                    )
                    .and_then(|mut statement| {
                        statement
                            .query_map(
                                params![partition, sort_prefix, after, now, one_more],
                                to_record,
                            )?
                            .collect::<rusqlite::Result<Vec<_>>>()
                    })
                    .map_err(interface_error)
            })
            .await?;
        let has_more = records.len() > limit;
        records.truncate(limit);
        let last = records.last().filter(|_| has_more);
        let next_page = last.map(|record| record.key.sort.clone());
        Ok(KvPage { records, next_page })
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        for key in keys {
            key.require_valid()?;
        }
        let keys = keys.to_vec();
        self.database
            .transact(move |transaction, now| {
                keys.iter().map(|key| find(transaction, key, now)).collect()
            })
            .await
    }
}

/// Each change deletes those that nobody needs any more.
#[async_trait]
impl RunningCounts for LocalKv {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        group.require_valid()?;
        let group = group.clone();
        let keep_until = unix_ms(keep_until)?;
        self.database
            .transact(move |transaction, now| {
                transaction
                    .execute("DELETE FROM group_counts WHERE keep_until <= ?1", [now])
                    .map_err(interface_error)?;
                transaction
                    .query_row(
                        "INSERT INTO group_counts (partition, sort, counting, completing, reports, keep_until)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                         ON CONFLICT DO UPDATE SET
                             counting = counting + excluded.counting,
                             completing = completing + excluded.completing,
                             reports = reports + excluded.reports,
                             keep_until = excluded.keep_until
                         RETURNING counting, completing, reports",
                        params![
                            group.partition,
                            group.sort,
                            to_integer(more.counting)?,
                            to_integer(more.completing)?,
                            to_integer(more.reports)?,
                            keep_until
                        ],
                        |row| {
                            Ok(GroupCounts {
                                counting: row.get::<_, i64>(0)?.unsigned_abs(),
                                completing: row.get::<_, i64>(1)?.unsigned_abs(),
                                reports: row.get::<_, i64>(2)?.unsigned_abs(),
                            })
                        },
                    )
                    .map_err(interface_error)
            })
            .await
    }
}

/// SQLite has no larger numbers.
fn to_integer(count: u64) -> Result<i64> {
    i64::try_from(count)
        .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))
}

fn find(transaction: &Transaction, key: &KvKey, now: i64) -> Result<Option<KvRecord>> {
    transaction
        .query_row(
            "SELECT partition, sort, value, version FROM kv
             WHERE partition = ?1 AND sort = ?2 AND (expires_at IS NULL OR expires_at > ?3)",
            params![key.partition, key.sort, now],
            to_record,
        )
        .optional()
        .map_err(interface_error)
}

fn to_record(row: &Row) -> rusqlite::Result<KvRecord> {
    Ok(KvRecord {
        key: KvKey {
            partition: row.get(0)?,
            sort: row.get(1)?,
        },
        value: row.get(2)?,
        version: row.get(3)?,
    })
}

fn version_if(rows_written: usize, version: String, key: &KvKey) -> Result<String> {
    if rows_written == 0 {
        return Err(InterfaceError::new(ErrorKind::Conflict, name(key)));
    }
    Ok(version)
}

fn name(key: &KvKey) -> String {
    format!("{}/{}", key.partition, key.sort)
}
