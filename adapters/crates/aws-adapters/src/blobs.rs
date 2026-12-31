use async_trait::async_trait;
use aws_config::SdkConfig;
use aws_sdk_s3::Client;
use aws_sdk_s3::config::http::HttpResponse;
use aws_sdk_s3::config::retry::RetryConfig;
use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::operation::get_object::{GetObjectError, GetObjectOutput};
use aws_sdk_s3::primitives::ByteStream;
use siem_contracts::interfaces::{BlobPage, BlobStore};
use siem_contracts::{BlobPath, ErrorKind, InterfaceError, Result};

use crate::errors::{has_code, interface_error};
use crate::{page_size, permanent};

const MAX_PAGE: i32 = 1_000;

pub struct S3BlobStore {
    pub client: Client,
    pub bucket: String,
}

impl S3BlobStore {
    pub fn new(config: &SdkConfig, bucket: &str) -> Self {
        // At another address than that of AWS, a bucket has no host name of its own.
        let has_own_address = config.endpoint_url().is_some();
        let config = aws_sdk_s3::config::Builder::from(config).force_path_style(has_own_address);
        Self {
            client: Client::from_conf(config.build()),
            bucket: bucket.to_owned(),
        }
    }
}

#[async_trait]
impl BlobStore for S3BlobStore {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        let without_retries = aws_sdk_s3::Config::builder().retry_config(RetryConfig::disabled());
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(path.as_str())
            .if_none_match("*")
            .body(ByteStream::from(data.to_vec()))
            .customize()
            .config_override(without_retries)
            .send()
            .await
            .map(|_| ())
            .map_err(interface_error)
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        let answer = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(path.as_str())
            .send()
            .await;
        read(answer.map_err(|error| read_error(error, path))?).await
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        // S3 has no empty ranges, but one byte also shows whether the object exists.
        let last = offset.saturating_add(length.max(1) - 1);
        let answer = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(path.as_str())
            .range(format!("bytes={offset}-{last}"))
            .send()
            .await;
        let mut data = match answer {
            Err(error) if has_code(&error, "InvalidRange") => Vec::new(),
            answer => read(answer.map_err(|error| read_error(error, path))?).await?,
        };
        data.truncate(usize::try_from(length).unwrap_or(usize::MAX));
        Ok(data)
    }

    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        let found = self
            .client
            .list_objects_v2()
            .bucket(&self.bucket)
            .prefix(prefix)
            .set_continuation_token(page.map(str::to_owned))
            .max_keys(page_size(limit, MAX_PAGE)?)
            .send()
            .await
            .map_err(interface_error)?;
        let paths = found
            .contents()
            .iter()
            .filter_map(|object| object.key())
            .map(|key| BlobPath::try_from(key).map_err(|_| permanent(format!("{key} is no path"))))
            .collect::<Result<_>>()?;
        Ok(BlobPage {
            paths,
            next_page: found.next_continuation_token,
        })
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(path.as_str())
            .send()
            .await
            .map(|_| ())
            .map_err(interface_error)
    }
}

fn read_error(error: SdkError<GetObjectError, HttpResponse>, path: &BlobPath) -> InterfaceError {
    if has_code(&error, "NoSuchKey") {
        return InterfaceError::new(ErrorKind::NotFound, path.as_str());
    }
    interface_error(error)
}

async fn read(object: GetObjectOutput) -> Result<Vec<u8>> {
    let data = object.body.collect().await.map_err(|error| {
        InterfaceError::new(ErrorKind::Retryable, format!("the read stopped: {error}"))
    })?;
    Ok(data.to_vec())
}
