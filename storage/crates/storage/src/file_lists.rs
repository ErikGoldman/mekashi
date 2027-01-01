//! Lists of files that somebody deletes later. They are in folders by the day on which that time began.

use futures::future::try_join_all;
use iceberg_tables::Day;
use siem_contracts::interfaces::BlobStore;
use siem_contracts::{BlobPath, ErrorKind, InterfaceError, Result};

const LISTED_AT_ONCE: usize = 1_000;
const DELETED_AT_ONCE: usize = 100;

/// Each with its day, the oldest first.
pub(crate) async fn all(blobs: &dyn BlobStore, folder: &str) -> Result<Vec<(Day, BlobPath)>> {
    let mut lists = Vec::new();
    let mut page = None;
    loop {
        let found = blobs.list(folder, page.as_deref(), LISTED_AT_ONCE).await?;
        for path in found.paths {
            lists.push((day_of(folder, &path)?, path));
        }
        page = found.next_page;
        if page.is_none() {
            return Ok(lists);
        }
    }
}

/// None if there is no list.
pub(crate) async fn first(blobs: &dyn BlobStore, folder: &str) -> Result<Option<(Day, BlobPath)>> {
    let lists = blobs.list(folder, None, 1).await?;
    let first = lists.paths.into_iter().next();
    first
        .map(|path| Ok((day_of(folder, &path)?, path)))
        .transpose()
}

/// Returns `conflict` if there is a list with this name.
pub(crate) async fn write(
    blobs: &dyn BlobStore,
    folder: &str,
    day: Day,
    name: &str,
    files: &[BlobPath],
) -> Result<()> {
    let path = format!("{folder}{}/{name}.json", day.name());
    let path = BlobPath::try_from(path).expect("names of tables and days can be in a path");
    let list = serde_json::to_vec(files).expect("paths are valid JSON");
    blobs.put_new(&path, &list).await
}

pub(crate) async fn read(blobs: &dyn BlobStore, list: &BlobPath) -> Result<Vec<BlobPath>> {
    let files = blobs.get(list).await?;
    serde_json::from_slice(&files).map_err(|_| no_list(list))
}

pub(crate) async fn delete_all(blobs: &dyn BlobStore, files: &[BlobPath]) -> Result<()> {
    for some in files.chunks(DELETED_AT_ONCE) {
        try_join_all(some.iter().map(|file| blobs.delete(file))).await?;
    }
    Ok(())
}

fn day_of(folder: &str, list: &BlobPath) -> Result<Day> {
    let day = list
        .strip_prefix(folder)
        .and_then(|it| it.split('/').next());
    day.and_then(Day::named).ok_or_else(|| no_list(list))
}

fn no_list(path: &BlobPath) -> InterfaceError {
    let message = format!("{} is no list of files", path.as_str());
    InterfaceError::new(ErrorKind::Permanent, message)
}
