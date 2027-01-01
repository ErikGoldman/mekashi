//! Large searches, and what each of them must find.

use std::sync::Mutex;

use iceberg_tables::TableFiles;
use siem_contracts::interfaces::BlobStore;
use siem_contracts::{Entity, Event, FinishedFile, TableName};
use storage::{SharedSearches, StartedSearch};
use table_rows::read_events;

use crate::World;

/// Each is a task of its own. With too many, the two searchers would not be done before the search is over.
const MOST_FILES: usize = 8;

struct Search {
    started: StartedSearch,
    wanted: Entity,
    /// What it must find. The files can be gone when somebody checks that.
    events: Vec<Event>,
}

#[derive(Default)]
pub struct SearchJournal(Mutex<Vec<Search>>);

/// Somebody looks for a value of some event.
pub async fn search_for_something(searches: &SharedSearches, world: &World) {
    let files = world.tables.files(TableName::Events);
    let files = fastrand::choose_multiple(files, MOST_FILES);
    let mut events = events_in(world, &files).await;
    let values = events.iter().flat_map(|event| event.indexed_values.clone());
    let Some(wanted) = fastrand::choice(values.collect::<Vec<_>>()) else {
        return;
    };
    if let Ok(started) = searches.start(&files, std::slice::from_ref(&wanted)).await {
        events.retain(|event| event.indexed_values.contains(&wanted));
        let search = Search {
            started,
            wanted,
            events,
        };
        world.journal.searches.0.lock().unwrap().push(search);
    }
}

/// A search can be given up, but one that is done has found everything. The last one began without any trouble.
pub async fn check_searches(world: &World) {
    let searches = std::mem::take(&mut *world.journal.searches.0.lock().unwrap());
    let files = TableFiles {
        blobs: world.blobs.clone(),
        root: "memory://".to_owned(),
    };
    let mut is_last_done = false;
    for search in searches {
        let copies = search.started.copies(&files).await.unwrap();
        is_last_done = copies.is_some();
        let Some(copies) = copies else { continue };
        let mut found = Vec::new();
        for path in copies {
            found.extend(read_events(world.blobs.get(&path).await.unwrap()).unwrap());
        }
        let wanted = names_of(&search.events);
        assert_eq!(names_of(&found), wanted, "{:?}", search.wanted);
    }
    assert!(is_last_done, "a search without trouble was not done");
}

async fn events_in(world: &World, files: &[FinishedFile]) -> Vec<Event> {
    let mut events = Vec::new();
    for file in files {
        events.extend(read_events(world.blobs.get(&file.path).await.unwrap()).unwrap());
    }
    events
}

/// The same event can be in two raw files.
fn names_of(events: &[Event]) -> Vec<(&str, &str)> {
    let names = events.iter();
    let mut names: Vec<_> = names
        .map(|event| (&**event.event_id, &**event.raw_object_id))
        .collect();
    names.sort_unstable();
    names
}
