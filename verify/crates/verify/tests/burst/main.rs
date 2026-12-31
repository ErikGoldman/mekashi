//! A burst from idle, as in the scale targets of the spec: 10,000 events per second, and no acknowledged request may be
//! lost. It prints how long everything took. `make load-test` runs it, because a slow machine must not fail a build.

mod senders;
mod world;

use std::env;
use std::time::{Duration, Instant};

use senders::{Burst, Logs, Sent, send_burst};
use world::World;

/// The spec wants 95% of all events to be ready for queries after two minutes, under normal load.
const FRESHNESS_TARGET: Duration = Duration::from_secs(120);
/// For a machine that cannot keep up. After this, what is missing counts as lost.
const PATIENCE: Duration = Duration::from_secs(30 * 60);
const LOOK_EVERY: Duration = Duration::from_secs(2);

fn setting(name: &str, default: u32) -> u32 {
    env::var(name).map_or(default, |value| value.parse().expect("a whole number"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "takes minutes and needs an idle machine: make load-test"]
async fn a_burst_from_idle_loses_nothing() {
    let source_id = env::var("LOAD_SOURCE").unwrap_or_else(|_| "cloudtrail".to_owned());
    let burst = Burst {
        logs: Logs::named(&source_id),
        events_per_second: setting("LOAD_EVENTS_PER_SECOND", 10_000),
        events_per_request: setting("LOAD_EVENTS_PER_REQUEST", 100),
        seconds: setting("LOAD_SECONDS", 60),
    };
    let world = World::start().await;
    let address = world.address();
    let started = Instant::now();
    println!("sending {} requests: {burst:?}", burst.requests());
    let sending = tokio::task::spawn_blocking(move || send_burst(&address, burst, started));
    let looking = tokio::spawn(async move {
        let arrivals = world.watch_arrivals(burst, started).await;
        (world, arrivals)
    });

    let sent = sending.await.unwrap();
    report_acceptance(&sent, burst);
    let (world, arrivals) = looking.await.unwrap();
    let mut waits = Vec::new();
    for request in &sent.acknowledged {
        let seen = arrivals.get(&request.record_id);
        let seen = seen.unwrap_or_else(|| panic!("{} was lost", request.record_id));
        waits.push(seen.saturating_sub(request.answered));
    }
    let fresh = at_share(&mut waits, 0.95);
    println!(
        "95% of the events were ready for queries after {fresh:.1?}, the last after {:.1?}",
        at_share(&mut waits, 1.0)
    );
    println!("target of the spec: {FRESHNESS_TARGET:?}");
    world.finish_every_queue(started).await;
    world.no_event_is_missing_or_there_twice(&sent, burst).await;
    println!(
        "the pipeline used {} of memory at most, without its other processes",
        memory("VmHWM:")
    );
}

/// Linux writes it for people, such as "812345 kB".
fn memory(line: &str) -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let amount = status.lines().find_map(|it| it.strip_prefix(line));
    amount.unwrap_or("an unknown amount").trim().to_owned()
}

fn report_acceptance(sent: &Sent, burst: Burst) {
    let mut waits: Vec<Duration> = sent
        .acknowledged
        .iter()
        .map(|it| it.answered - it.due)
        .collect();
    let last = sent
        .acknowledged
        .iter()
        .map(|it| it.answered)
        .max()
        .unwrap();
    let events = sent.acknowledged.len() as f64 * f64::from(burst.events_per_request);
    println!(
        "accepted {} requests, {:.0} events per second, and {} answers were no acknowledgement",
        sent.acknowledged.len(),
        events / last.as_secs_f64(),
        sent.refused
    );
    println!(
        "an answer took {:.1?} (half), {:.1?} (99%), {:.1?} (all)",
        at_share(&mut waits, 0.5),
        at_share(&mut waits, 0.99),
        at_share(&mut waits, 1.0)
    );
}

fn at_share(waits: &mut [Duration], share: f64) -> Duration {
    waits.sort();
    waits[((waits.len() - 1) as f64 * share).ceil() as usize]
}
