use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::settings::find_with_version;
use siem_contracts::{Id, Result};

/// How much of the money for a case is spent or about to be spent, by all its investigations.
///
/// `core/case_spending` proves that this keeps every case within its limit, however many investigations run at once
/// or break off. That needs each write here to fail if the record has changed since it was read or written here.
pub(crate) struct CaseSpending<'a>(pub &'a dyn Kv);

#[derive(Serialize, Deserialize)]
struct Spending {
    reserved_microusd: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct SeenSpending {
    pub reserved_microusd: u64,
    /// None if nothing was ever spent.
    version: Option<String>,
}

impl CaseSpending<'_> {
    pub async fn look(&self, case_id: &Id) -> Result<SeenSpending> {
        let found = find_with_version::<Spending>(self.0, &key(case_id)).await?;
        Ok(match found {
            Some((spending, version)) => SeenSpending {
                reserved_microusd: spending.reserved_microusd,
                version: Some(version),
            },
            None => SeenSpending {
                reserved_microusd: 0,
                version: None,
            },
        })
    }

    pub async fn write(
        &self,
        case_id: &Id,
        seen: &SeenSpending,
        reserved_microusd: u64,
    ) -> Result<SeenSpending> {
        let key = key(case_id);
        let spending = Spending { reserved_microusd };
        let value = serde_json::to_string(&spending).expect("a number is valid JSON");
        let version = match &seen.version {
            Some(version) => self.0.compare_and_set(&key, version, &value, None).await?,
            None => self.0.put_if_absent(&key, &value, None).await?,
        };
        Ok(SeenSpending {
            reserved_microusd,
            version: Some(version),
        })
    }
}

fn key(case_id: &Id) -> KvKey {
    KvKey {
        partition: "case_spending".into(),
        sort: case_id.to_string(),
    }
}
