//! Parsers written by AI that wait for a person, and the setting that says which ones need nobody.

use siem_contracts::interfaces::Kv;
use siem_contracts::settings::{
    all_records, expire_record, find_record, save_record, setting_for_source,
};
use siem_contracts::{
    ActiveParser, AutomaticFrom, ErrorKind, InterfaceError, NonEmptyText, ParserAcceptanceSetting,
    ParserProposal, Result, SettingEditor, SettingName, Sha256, SourceId, SourceScope, kv_keys,
};

use crate::promotion::{Candidate, ParserPromoter, PromotionError, PromotionReport};

/// The least confidence of the reviewer with which a parser for this source goes live without a person.
pub(crate) async fn automatic_from(kv: &dyn Kv, source_id: &SourceId) -> Result<AutomaticFrom> {
    let setting: Option<ParserAcceptanceSetting> =
        setting_for_source(kv, kv_keys::parser_acceptance, source_id).await?;
    Ok(setting.map_or(AutomaticFrom::Never, |setting| setting.automatic_from))
}

/// The setting for all sources, and that of each source that has its own.
pub async fn parser_acceptances(kv: &dyn Kv) -> Result<Vec<ParserAcceptanceSetting>> {
    all_records(kv, kv_keys::PARSER_ACCEPTANCES).await
}

/// Counts from the next review on. A parser that waits already still needs a person.
pub async fn save_parser_acceptance(
    editor: &SettingEditor<'_>,
    setting: &ParserAcceptanceSetting,
) -> Result<()> {
    let key = kv_keys::parser_acceptance(&setting.scope);
    editor
        .save(SettingName::ParserAcceptance, &key, setting)
        .await
}

/// The source follows the setting for all sources again.
pub async fn remove_own_parser_acceptance(
    editor: &SettingEditor<'_>,
    source_id: SourceId,
) -> Result<()> {
    let key = kv_keys::parser_acceptance(&SourceScope::Source(source_id));
    editor.remove(SettingName::ParserAcceptance, &key).await
}

pub(crate) async fn keep_for_a_person(kv: &dyn Kv, proposal: &ParserProposal) -> Result<()> {
    let key = kv_keys::parser_proposal(&proposal.source_id, &proposal.fingerprint);
    save_record(kv, &key, proposal).await
}

/// Those that a person can still accept. Any newer parser makes the others useless.
pub async fn waiting_proposals(kv: &dyn Kv, source_id: &SourceId) -> Result<Vec<ParserProposal>> {
    let mut proposals: Vec<ParserProposal> =
        all_records(kv, &kv_keys::parser_proposals(source_id)).await?;
    let active: Option<ActiveParser> = find_record(kv, &kv_keys::active_parser(source_id)).await?;
    let active_seq = active.map(|parser| parser.promotion_seq);
    proposals.retain(|proposal| Some(proposal.replaces_seq) == active_seq);
    Ok(proposals)
}

impl ParserPromoter {
    /// Lets a parser go live that waits for a person. It must pass all checks again, because logs and tests may have come
    /// since. If it does not, it still waits.
    pub async fn accept_proposal(
        &self,
        source_id: &SourceId,
        fingerprint: &Sha256,
        person: &NonEmptyText,
    ) -> std::result::Result<PromotionReport, PromotionError> {
        let waiting = waiting_proposals(&*self.kv, source_id).await?;
        let found = waiting
            .into_iter()
            .find(|it| it.fingerprint == *fingerprint);
        let proposal = found.ok_or_else(|| {
            InterfaceError::new(ErrorKind::NotFound, "this parser does not wait any more")
        })?;
        let candidate = Candidate {
            source_id: proposal.source_id,
            program: proposal.program,
            new_tests: proposal.new_tests,
            written_by_ai: true,
        };
        self.promote(&candidate, Some(person)).await
    }

    /// The logs that it would have read still wait for a person.
    pub async fn reject_proposal(&self, source_id: &SourceId, fingerprint: &Sha256) -> Result<()> {
        let key = kv_keys::parser_proposal(source_id, fingerprint);
        match self.kv.get(&key).await {
            Ok(proposal) => {
                expire_record(&*self.kv, &proposal, &self.clock.now()).await?;
                Ok(())
            }
            Err(error) if error.kind == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}
