use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use siem_contracts::interfaces::{BlobPage, BlobStore};
use siem_contracts::{BlobPath, ErrorKind, InterfaceError, Result};
use uuid::Uuid;

use crate::{blocking, require_positive_limit};

/// Unfinished files wait here. No blob path can start with a dot.
const UNFINISHED: &str = ".unfinished";

/// Keeps each object as a file at its path under `root`.
///
/// Unlike in a cloud store, `raw/a` and `raw/a/b` cannot both be objects, because a file cannot also
/// be a folder. The storage layout never needs that.
pub struct LocalBlobStore {
    root: PathBuf,
}

impl LocalBlobStore {
    pub fn open(root: &Path) -> Result<Self> {
        let unfinished = root.join(UNFINISHED);
        fs::create_dir_all(&unfinished).map_err(|error| interface_error(root, &error))?;
        Ok(Self {
            root: root.to_owned(),
        })
    }

    /// `BlobPath` allows the segments `.` and `..`, which here could leave the root.
    fn file(&self, path: &BlobPath) -> Result<PathBuf> {
        if path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        {
            let message = format!("{} is not a safe path", path.as_str());
            return Err(InterfaceError::new(ErrorKind::Permanent, message));
        }
        Ok(self.root.join(path.as_str()))
    }
}

#[async_trait]
impl BlobStore for LocalBlobStore {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        let root = self.root.clone();
        let file = self.file(path)?;
        let data = data.to_vec();
        blocking(move || {
            write_new_file(&root, &file, &data).map_err(|error| interface_error(&file, &error))
        })
        .await
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        let file = self.file(path)?;
        blocking(move || fs::read(&file).map_err(|error| interface_error(&file, &error))).await
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        let file = self.file(path)?;
        blocking(move || {
            read_range(&file, offset, length).map_err(|error| interface_error(&file, &error))
        })
        .await
    }

    /// Reads all names under the prefix for every page, which is fast enough for one machine.
    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        require_positive_limit(limit)?;
        let root = self.root.clone();
        let prefix = prefix.to_owned();
        let after = page.map(str::to_owned);
        blocking(move || {
            let mut names = Vec::new();
            collect_names(&root, "", &prefix, &mut names)
                .map_err(|error| interface_error(&root, &error))?;
            names.sort_unstable();
            let mut remaining = names
                .into_iter()
                .filter(|name| after.as_ref().is_none_or(|after| name > after));
            let found: Vec<String> = remaining.by_ref().take(limit).collect();
            let next_page = remaining.next().and(found.last().cloned());
            // A file that someone else put here may have a name that no blob can have.
            let paths = found
                .into_iter()
                .filter_map(|name| BlobPath::try_from(name).ok())
                .collect();
            Ok(BlobPage { paths, next_page })
        })
        .await
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        let file = self.file(path)?;
        blocking(move || match fs::remove_file(&file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            deleted => deleted.map_err(|error| interface_error(&file, &error)),
        })
        .await
    }
}

/// Writes the data elsewhere first and then links it into place. The link fails if the file exists,
/// and nobody ever sees a file that is only partly written.
fn write_new_file(root: &Path, file: &Path, data: &[u8]) -> io::Result<()> {
    let folder = file.parent().expect("a blob path has at least two parts");
    fs::create_dir_all(folder)?;
    let unfinished = root.join(UNFINISHED).join(Uuid::new_v4().to_string());
    let written = File::create_new(&unfinished)
        .and_then(|mut new| {
            new.write_all(data)?;
            new.sync_all()
        })
        .and_then(|()| fs::hard_link(&unfinished, file))
        .and_then(|()| sync_folders(root, folder));
    fs::remove_file(&unfinished)?;
    written
}

/// Without this, a power failure can lose the name of a file whose content is safe.
fn sync_folders(root: &Path, folder: &Path) -> io::Result<()> {
    folder
        .ancestors()
        .take_while(|ancestor| ancestor.starts_with(root))
        .try_for_each(|ancestor| File::open(ancestor)?.sync_all())
}

fn read_range(file: &Path, offset: u64, length: u64) -> io::Result<Vec<u8>> {
    let mut file = File::open(file)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    file.take(length).read_to_end(&mut data)?;
    Ok(data)
}

fn collect_names(
    folder: &Path,
    folder_name: &str,
    prefix: &str,
    names: &mut Vec<String>,
) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = format!("{folder_name}{}", entry.file_name().to_string_lossy());
        if name == UNFINISHED {
            continue;
        }
        if entry.file_type()?.is_dir() {
            let name = format!("{name}/");
            if name.starts_with(prefix) || prefix.starts_with(&name) {
                collect_names(&entry.path(), &name, prefix, names)?;
            }
        } else if name.starts_with(prefix) {
            names.push(name);
        }
    }
    Ok(())
}

fn interface_error(path: &Path, error: &io::Error) -> InterfaceError {
    let kind = match error.kind() {
        io::ErrorKind::NotFound => ErrorKind::NotFound,
        io::ErrorKind::AlreadyExists => ErrorKind::Conflict,
        io::ErrorKind::PermissionDenied => ErrorKind::Denied,
        io::ErrorKind::NotADirectory | io::ErrorKind::IsADirectory => ErrorKind::Permanent,
        _ => ErrorKind::Retryable,
    };
    InterfaceError::new(kind, format!("{}: {error}", path.display()))
}
