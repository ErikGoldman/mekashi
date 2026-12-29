use std::collections::HashMap;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{
    Committing, CommittingCall, CommittingReply, ParserVersion, Services, StageProgram,
};
use siem_contracts::interfaces::{Disposition, Message};
use siem_contracts::{ErrorKind, InterfaceError, Result, SnapshotId, TableName};

use crate::commit_log::{Changes, CommitLog, Item, Landed, NewestState};

/// What the messages of one queue ask for, and how it gets into a table.
#[async_trait]
pub(crate) trait Committer: Sync {
    /// The body of a message.
    type Request: DeserializeOwned + Send + Sync;
    type Item: Item;

    fn log(&self) -> &CommitLog<Self::Item>;

    fn table_of(request: &Self::Request) -> TableName;

    fn item(request: &Self::Request) -> Self::Item;

    /// No two of the requests have the same key.
    fn changes(
        requests: &[&Self::Request],
        table: &NewestState<'_, Self::Item>,
    ) -> Changes<Self::Item>;

    /// Tells later stages that the rows are visible, if any stage waits for them.
    async fn announce(&self, request: &Self::Request, snapshot_id: &SnapshotId) -> Result<()>;
}

/// The proved program `core/committer` runs the stage. It decides what goes into the table, and finishes a
/// message only once the table has its rows or newer ones. [`CommitServices`] carries the steps out.
pub(crate) async fn handle<C: Committer>(
    committer: &C,
    program: &dyn StageProgram<Committing>,
    messages: &[Message],
) -> Disposition {
    let mut services = CommitServices {
        committer,
        messages,
        loaded: HashMap::new(),
        table: None,
    };
    run_stage(program, &mut services, messages).await
}

/// Carries out what the program asks for while it handles one batch. Every step can be repeated.
struct CommitServices<'a, C: Committer> {
    committer: &'a C,
    messages: &'a [Message],
    /// By the place of the message.
    loaded: HashMap<u32, C::Request>,
    /// As it was at the last look. A commit uses it up.
    table: Option<NewestState<'a, C::Item>>,
}

#[async_trait]
impl<C: Committer> Services<Committing> for CommitServices<'_, C> {
    async fn answer(&mut self, call: CommittingCall) -> CommittingReply {
        let result = match call {
            CommittingCall::Load { message } => return self.load(message),
            CommittingCall::Look => self.look().await,
            CommittingCall::Commit { messages } => self.commit(&messages).await,
            CommittingCall::Announce { message } => self.announce(message).await,
        };
        result.unwrap_or_else(|error| {
            tracing::warn!(%error, "a step of a commit failed");
            CommittingReply::NotDone
        })
    }
}

impl<C: Committer> CommitServices<'_, C> {
    fn load(&mut self, message: u32) -> CommittingReply {
        let Some(Message { body, .. }) = self.messages.get(message as usize) else {
            return CommittingReply::NotDone;
        };
        let request: C::Request = match serde_json::from_str(body) {
            Ok(request) => request,
            Err(error) => {
                tracing::warn!(%error, "a message does not ask for rows");
                return CommittingReply::Unusable;
            }
        };
        let (table, own_table) = (C::table_of(&request), self.committer.log().table());
        if table != own_table {
            tracing::error!(%table, %own_table, "alarm: rows came to the committer of another table");
            return CommittingReply::NotDone;
        }
        let item = C::item(&request);
        self.loaded.insert(message, request);
        CommittingReply::Item {
            key: item.key().into(),
            version: item.version(),
        }
    }

    async fn look(&mut self) -> Result<CommittingReply> {
        // The old look keeps others from the table.
        self.table = None;
        let table = self.committer.log().newest().await?;
        let count = u32::try_from(self.messages.len()).expect("a batch is small");
        let versions = (0..count).map(|message| {
            let item = C::item(self.loaded.get(&message)?);
            let stored = table.find(item.key())?.item.version();
            alarm_if_two_parsers_have_one_number(&item, &stored);
            Some(stored)
        });
        let versions = versions.collect();
        self.table = Some(table);
        Ok(CommittingReply::Table(versions))
    }

    async fn commit(&mut self, messages: &[u32]) -> Result<CommittingReply> {
        let table = self.table.take().ok_or_else(unknown)?;
        let requests = messages.iter().map(|message| self.loaded.get(message));
        let requests: Vec<_> = requests.collect::<Option<_>>().ok_or_else(unknown)?;
        let changes = C::changes(&requests, &table);
        match table.commit(changes).await {
            Ok(()) => Ok(CommittingReply::Done),
            Err(error) if matches!(error.kind, ErrorKind::Permanent | ErrorKind::NotFound) => {
                tracing::warn!(%error, count = requests.len(), "a commit can never work");
                Ok(CommittingReply::Refused)
            }
            Err(error) => Err(error),
        }
    }

    async fn announce(&self, message: u32) -> Result<CommittingReply> {
        let request = self.loaded.get(&message).ok_or_else(unknown)?;
        let table = self.table.as_ref().ok_or_else(unknown)?;
        let item = C::item(request);
        let landed: &Landed<_> = table.find(item.key()).ok_or_else(unknown)?;
        self.committer
            .announce(request, &landed.snapshot_id)
            .await?;
        Ok(CommittingReply::Done)
    }
}

/// The program commits neither of them, and tries again until a person looks at it.
fn alarm_if_two_parsers_have_one_number(item: &impl Item, stored: &ParserVersion) {
    let version = item.version();
    if version.promotion_seq == stored.promotion_seq && version != *stored {
        let key = item.key();
        tracing::error!(key, ?version, ?stored, "alarm: two parsers have one number");
    }
}

fn unknown() -> InterfaceError {
    let message = "the program named a message without rows, or did not look at the table";
    InterfaceError::new(ErrorKind::Permanent, message)
}
