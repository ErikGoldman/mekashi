use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use aws_adapters::EcsFleet;
use aws_config::SdkConfig;
use budget::{CostRecorder, SpendingLimit};
use decision_programs::ProgramClient;
use pipeline::{LOOK_INTERVAL, PROGRAM_TIME_LIMIT, ScaledProgram, Scaler, ScalerSeams};
use siem_contracts::interfaces::{Kv, Work};
use siem_contracts::{Result, SystemClock};

use crate::{Places, Stopping, find_queues};

/// What the program needs that decides how many copies the others get.
#[derive(Clone, Debug, clap::Args)]
pub struct ScaleSettings {
    #[command(flatten)]
    pub places: Places,
    /// The ECS cluster with the services.
    #[arg(long, env = "SIEM_CLUSTER")]
    pub cluster: String,
    /// The services that follow their work, as JSON: `{"<service>": {"stages": […], "jobs": […], "most": 100}}`.
    #[arg(long, env = "SIEM_SCALED_SERVICES", value_parser = read_services)]
    pub services: ScaledServices,
    /// The folder with the programs of the core.
    #[arg(long, env = "SIEM_PROGRAMS")]
    pub programs: PathBuf,
}

#[derive(Clone, Debug)]
pub struct ScaledServices(BTreeMap<String, ScaledProgram>);

fn read_services(text: &str) -> serde_json::Result<ScaledServices> {
    serde_json::from_str(text).map(ScaledServices)
}

/// Looks again and again until the process has to stop.
pub async fn scale(
    settings: ScaleSettings,
    config: &SdkConfig,
    mut stopping: Stopping,
) -> Result<()> {
    let queues = find_queues(&settings.places, config).await?;
    let kv: Arc<dyn Kv> = Arc::new(settings.places.kv(config));
    let fleet = EcsFleet {
        client: aws_sdk_ecs::Client::new(config),
        cluster: settings.cluster,
    };
    let clock = Arc::new(SystemClock);
    let limit = ProgramClient::of_decision(&settings.programs, PROGRAM_TIME_LIMIT);
    let decision = ProgramClient::of_decision(&settings.programs, PROGRAM_TIME_LIMIT);
    let seams = ScalerSeams {
        limit: SpendingLimit {
            kv: kv.clone(),
            clock: clock.clone(),
            program: Arc::new(limit),
        },
        budget: Arc::new(CostRecorder {
            costs: queues.costs.clone(),
            clock: clock.clone(),
        }),
        kv,
        clock,
        fleet: Arc::new(fleet),
        decision: Arc::new(decision),
    };
    let work = queues.map(|_, queue| queue.clone() as Arc<dyn Work>);
    let mut scaler = Scaler::new(settings.services.0, &work, seams);
    while !stopping.is_wanted() {
        scaler.look().await;
        stopping.sleep(LOOK_INTERVAL).await;
    }
    Ok(())
}
