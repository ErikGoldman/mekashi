use serde::Deserialize;
use serde_json::Value;
use siem_contracts::interfaces::Kv;
use siem_contracts::{
    ActiveParser, ErrorKind, Id, NonEmptyText, Result, SchemaVersion, SourceId, kv_keys,
};

use crate::event_settings::AllEventSettings;

/// A parser that people wrote, for a source to begin with.
pub struct StarterParser {
    pub source_id: &'static str,
    pub program: &'static str,
    samples: &'static str,
}

/// A log and what rules see of its events.
#[derive(Clone, Debug, Deserialize)]
pub struct SampleLog {
    /// A text, or an object if the source sends JSON.
    log: Value,
    pub events: Vec<Value>,
}

impl SampleLog {
    pub fn text(&self) -> String {
        match &self.log {
            Value::String(text) => text.clone(),
            json => json.to_string(),
        }
    }
}

/// Logs that the starter parser of a source reads. None if the source has no such parser.
pub fn sample_logs(source_id: &SourceId) -> Option<Vec<SampleLog>> {
    let mut starters = STARTER_PARSERS.iter();
    let starter = starters.find(|it| it.source_id == source_id.as_str())?;
    Some(serde_json::from_str(starter.samples).expect("a test reads them"))
}

pub const STARTER_PARSERS: [StarterParser; 5] = [
    StarterParser {
        source_id: "cloudtrail",
        program: include_str!("../../../starter/cloudtrail.vrl"),
        samples: include_str!("../../../starter/samples/cloudtrail.json"),
    },
    StarterParser {
        source_id: "google_workspace",
        program: include_str!("../../../starter/google_workspace.vrl"),
        samples: include_str!("../../../starter/samples/google_workspace.json"),
    },
    StarterParser {
        source_id: "syslog",
        program: include_str!("../../../starter/syslog.vrl"),
        samples: include_str!("../../../starter/samples/syslog.json"),
    },
    StarterParser {
        source_id: "mekashi_audit",
        program: include_str!("../../../starter/mekashi_audit.vrl"),
        samples: include_str!("../../../starter/samples/mekashi_audit.json"),
    },
    StarterParser {
        source_id: "mekashi_test",
        program: include_str!("../../../starter/mekashi_test.vrl"),
        samples: include_str!("../../../starter/samples/mekashi_test.json"),
    },
];

impl StarterParser {
    /// Before the promotion flow has numbered any parser, the first one has number 1.
    fn as_first_version(&self, settings: &AllEventSettings) -> ActiveParser {
        let source_id = SourceId::try_from(self.source_id).expect("a valid source ID");
        ActiveParser {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            settings: settings.of(&source_id),
            only_settings_changed: None,
            source_id,
            parser_id: Id::try_from(format!("{}-parser", self.source_id)).expect("a valid ID"),
            promotion_seq: 1.try_into().expect("1 is positive"),
            program: NonEmptyText::try_from(self.program).expect("it is not empty"),
            promoted_at: None,
            promoted_by: None,
            restores: None,
            written_by_ai: None,
        }
    }
}

/// Gives each starter source its parser, unless it already has one.
pub async fn install_starter_parsers(kv: &dyn Kv) -> Result<()> {
    let settings = AllEventSettings::load(kv).await?;
    for starter in &STARTER_PARSERS {
        let parser = starter.as_first_version(&settings);
        let value = serde_json::to_string(&parser).expect("a parser is valid JSON");
        let key = kv_keys::active_parser(&parser.source_id);
        match kv.put_if_absent(&key, &value, None).await {
            Err(error) if error.kind == ErrorKind::Conflict => {}
            installed => {
                installed?;
            }
        }
    }
    Ok(())
}
