use async_trait::async_trait;
use aws_sdk_secretsmanager::Client;
use siem_contracts::interfaces::Secrets;
use siem_contracts::{ErrorKind, InterfaceError, Result};

use crate::errors::{has_code, interface_error};
use crate::permanent;

pub struct SecretsManager {
    pub client: Client,
    /// Stands before each name, so that several systems can share an account.
    pub prefix: String,
}

impl SecretsManager {
    /// Gives a value to a secret that exists already, such as one of an installation that has none yet.
    pub async fn fill(&self, name: &str, value: &str) -> Result<()> {
        let request = self.client.put_secret_value();
        let request = request.secret_id(format!("{}{name}", self.prefix));
        let filled = request.secret_string(value).send().await;
        filled.map(|_| ()).map_err(interface_error)
    }
}

#[async_trait]
impl Secrets for SecretsManager {
    async fn get(&self, name: &str) -> Result<String> {
        let answer = self
            .client
            .get_secret_value()
            .secret_id(format!("{}{name}", self.prefix))
            .send()
            .await;
        match answer {
            Ok(secret) => secret
                .secret_string
                .ok_or_else(|| permanent(format!("the secret {name} is not text"))),
            Err(error) if has_code(&error, "ResourceNotFoundException") => {
                Err(InterfaceError::new(ErrorKind::NotFound, name))
            }
            Err(error) => Err(interface_error(error)),
        }
    }
}
