use siem_contracts::interfaces::Kv;
use siem_contracts::{
    ActiveParser, ErrorKind, Id, NonEmptyText, Result, SchemaVersion, SourceId, kv_keys,
};

/// A parser that people wrote, for a source to begin with.
pub struct StarterParser {
    pub source_id: &'static str,
    pub program: &'static str,
}

pub const STARTER_PARSERS: [StarterParser; 3] = [
    StarterParser {
        source_id: "cloudtrail",
        program: include_str!("../../../starter/cloudtrail.vrl"),
    },
    StarterParser {
        source_id: "google_workspace",
        program: include_str!("../../../starter/google_workspace.vrl"),
    },
    StarterParser {
        source_id: "syslog",
        program: include_str!("../../../starter/syslog.vrl"),
    },
];

impl StarterParser {
    /// Before the promotion flow has numbered any parser, the first one has number 1.
    pub fn as_first_version(&self) -> ActiveParser {
        ActiveParser {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            source_id: SourceId::try_from(self.source_id).expect("a valid source ID"),
            parser_id: Id::try_from(format!("{}-parser", self.source_id)).expect("a valid ID"),
            promotion_seq: 1.try_into().expect("1 is positive"),
            program: NonEmptyText::try_from(self.program).expect("it is not empty"),
            promoted_at: None,
            restores: None,
            written_by_ai: None,
        }
    }
}

/// Gives each starter source its parser, unless it already has one.
pub async fn install_starter_parsers(kv: &dyn Kv) -> Result<()> {
    for starter in &STARTER_PARSERS {
        let parser = starter.as_first_version();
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
