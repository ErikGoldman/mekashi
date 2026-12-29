use siem_contracts::interfaces::Kv;
use siem_contracts::settings::{all_records, find_record};
use siem_contracts::{ActiveParser, ErrorKind, Result, SourceId, kv_keys};

/// Every parser that the source ever used, the active one first.
pub async fn versions(kv: &dyn Kv, source_id: &SourceId) -> Result<Vec<ActiveParser>> {
    let active: Option<ActiveParser> = find_record(kv, &kv_keys::active_parser(source_id)).await?;
    let mut versions: Vec<ActiveParser> =
        all_records(kv, &kv_keys::older_parsers(source_id)).await?;
    // It can be in both places, if somebody was stopped before the next one became active.
    versions.retain(|old| {
        active
            .as_ref()
            .is_none_or(|it| old.promotion_seq < it.promotion_seq)
    });
    versions.extend(active);
    versions.reverse();
    Ok(versions)
}

/// Fails with a conflict if the active parser is not `current` any more.
pub(super) async fn activate(
    kv: &dyn Kv,
    current: Option<&(ActiveParser, String)>,
    new: &ActiveParser,
) -> Result<()> {
    let key = kv_keys::active_parser(&new.source_id);
    let value = to_json(new);
    match current {
        None => kv.put_if_absent(&key, &value, None).await?,
        Some((old, version)) => {
            // First, so that no version is ever lost.
            keep(kv, old).await?;
            kv.compare_and_set(&key, version, &value, None).await?
        }
    };
    Ok(())
}

/// Only one parser ever has a number, so a record that exists already is the same.
async fn keep(kv: &dyn Kv, old: &ActiveParser) -> Result<()> {
    let key = kv_keys::older_parser(&old.source_id, old.promotion_seq);
    match kv.put_if_absent(&key, &to_json(old), None).await {
        Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
        kept => kept.map(|_| ()),
    }
}

fn to_json(parser: &ActiveParser) -> String {
    serde_json::to_string(parser).expect("a parser is valid JSON")
}
