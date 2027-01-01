use std::ops::Range;
use std::sync::Arc;

use bytes::Bytes;
use futures::FutureExt;
use futures::future::BoxFuture;
use parquet::arrow::arrow_reader::ArrowReaderOptions;
use parquet::arrow::async_reader::AsyncFileReader;
use parquet::errors::ParquetError;
use parquet::file::metadata::{ParquetMetaData, ParquetMetaDataReader};
use siem_contracts::interfaces::BlobStore;
use siem_contracts::{BlobPath, ErrorKind, InterfaceError, Result};

use crate::errors::permanent;

/// The end of a file, which says where its columns are, is seldom longer.
const USUAL_FOOTER_BYTES: usize = 32 * 1024;

/// The files of the tables. Iceberg names each by its full address.
#[derive(Clone)]
pub struct TableFiles {
    pub blobs: Arc<dyn BlobStore>,
    /// The address of the blob store, such as `s3://bucket/`.
    pub root: String,
}

impl TableFiles {
    pub async fn write(&self, address: &str, data: &[u8]) -> Result<()> {
        self.blobs.put_new(&self.path(address)?, data).await
    }

    pub async fn read(&self, address: &str) -> Result<Vec<u8>> {
        let read = self.blobs.get(&self.path(address)?).await;
        read.map_err(gone_meanwhile)
    }

    pub async fn delete(&self, address: &str) -> Result<()> {
        self.blobs.delete(&self.path(address)?).await
    }

    /// Where the files of a table are.
    pub(crate) fn location(&self, table: &str) -> String {
        format!("{}tables/siem/{table}", self.root)
    }

    /// The beginning of the paths of all files of a table, and of no others.
    pub fn folder(&self, table: &str) -> String {
        format!("tables/siem/{table}/")
    }

    pub fn address(&self, path: &BlobPath) -> String {
        format!("{}{}", self.root, path.as_str())
    }

    pub fn path(&self, address: &str) -> Result<BlobPath> {
        let path = address.strip_prefix(&self.root);
        path.and_then(|path| BlobPath::try_from(path).ok())
            .ok_or_else(|| permanent(format!("{address} is not below {}", self.root)))
    }

    pub fn open(&self, address: &str, bytes: u64) -> Result<OpenFile> {
        Ok(OpenFile {
            blobs: self.blobs.clone(),
            path: self.path(address)?,
            bytes,
        })
    }
}

/// A Parquet file of which only the wanted columns are read.
pub struct OpenFile {
    blobs: Arc<dyn BlobStore>,
    path: BlobPath,
    bytes: u64,
}

impl AsyncFileReader for OpenFile {
    fn get_bytes(&mut self, range: Range<u64>) -> BoxFuture<'_, parquet::errors::Result<Bytes>> {
        async move {
            let length = range.end - range.start;
            let read = self.blobs.get_range(&self.path, range.start, length).await;
            let data = read.map_err(|error| ParquetError::External(Box::new(error)))?;
            Ok(Bytes::from(data))
        }
        .boxed()
    }

    fn get_metadata<'a>(
        &'a mut self,
        _options: Option<&'a ArrowReaderOptions>,
    ) -> BoxFuture<'a, parquet::errors::Result<Arc<ParquetMetaData>>> {
        async move {
            let bytes = self.bytes;
            let reader = ParquetMetaDataReader::new().with_prefetch_hint(Some(USUAL_FOOTER_BYTES));
            Ok(Arc::new(reader.load_and_finish(self, bytes).await?))
        }
        .boxed()
    }
}

/// Later commits can delete an old metadata file between the look at the catalog and the read. The next look finds a newer one.
pub fn gone_meanwhile(error: InterfaceError) -> InterfaceError {
    match error.kind {
        ErrorKind::NotFound => InterfaceError::new(ErrorKind::Retryable, error.message),
        _ => error,
    }
}

/// A file that cannot be reached is another problem than one that cannot be read.
pub fn parquet_error(name: &str, error: ParquetError) -> InterfaceError {
    match error {
        ParquetError::External(cause) => match cause.downcast::<InterfaceError>() {
            Ok(unreachable) => *unreachable,
            Err(cause) => permanent(format!("{name}: {cause}")),
        },
        error => InterfaceError::new(ErrorKind::Permanent, format!("{name}: {error}")),
    }
}
