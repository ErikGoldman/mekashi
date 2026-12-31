use async_trait::async_trait;
use aws_sdk_ecs::Client;
use siem_contracts::Result;
use siem_contracts::interfaces::{Copies, Fleet};

use crate::errors::interface_error;
use crate::permanent;

/// The services of one ECS cluster.
pub struct EcsFleet {
    pub client: Client,
    pub cluster: String,
}

#[async_trait]
impl Fleet for EcsFleet {
    async fn copies(&self, program: &str) -> Result<Copies> {
        let asked = self.client.describe_services().cluster(&self.cluster);
        let answer = asked.services(program).send().await;
        let services = answer.map_err(interface_error)?.services;
        let service = services.and_then(|found| found.into_iter().next());
        let service = service.ok_or_else(|| permanent(format!("no service {program}")))?;
        // It is never negative.
        let count = |copies: i32| u64::try_from(copies).unwrap_or(0);
        Ok(Copies {
            wanted: count(service.desired_count),
            running: count(service.running_count),
        })
    }

    async fn want(&self, program: &str, copies: u64) -> Result<()> {
        let count = i32::try_from(copies).map_err(|_| permanent("too many copies"))?;
        let update = self.client.update_service().cluster(&self.cluster);
        let update = update.service(program).desired_count(count);
        update.send().await.map_err(interface_error)?;
        Ok(())
    }
}
