//! 50 incidents with a known root cause that the signals do not show, to measure how well a model investigates.
//!
//! There are ten kinds, each with five sets of names. **A model drafted them, and no person has agreed to them yet.** Nothing in
//! them comes from a real system.

mod kinds;
mod logs;

pub struct SeededIncident {
    pub name: String,
    /// In words, for a person who compares it with a report.
    pub root_cause: String,
    /// A report that does not name it has not found the root cause. It is in no signal of the case.
    pub must_name: String,
    /// Finds `must_name` with what the signals say, so the logs have the answer.
    pub solution: String,
    pub logs: Vec<Log>,
}

/// What a sender sends at once.
pub struct Log {
    pub source_id: &'static str,
    pub body: String,
}

/// Who and what an incident is about.
struct Cast {
    /// The rule finds this one.
    user: &'static str,
    /// Somebody whose part only the logs show.
    other: &'static str,
    robot: &'static str,
    /// Where the logs of the signal come from.
    seen_ip: &'static str,
    /// Where it began.
    first_ip: &'static str,
    inside_ip: &'static str,
    seen_host: &'static str,
    first_host: &'static str,
    key: &'static str,
    app: &'static str,
    job: &'static str,
    day: &'static str,
}

const CASTS: [Cast; 5] = [
    Cast {
        user: "maria.lopez",
        other: "h.brandt",
        robot: "build-bot",
        seen_ip: "203.0.113.41",
        first_ip: "198.51.100.17",
        inside_ip: "10.0.3.21",
        seen_host: "db-1.example.com",
        first_host: "web-2.example.com",
        key: "AKIAEXAMPLE4QX7",
        app: "Mail Sync Pro",
        job: "nightly-export",
        day: "2026-01-15",
    },
    Cast {
        user: "p.novak",
        other: "aisha.khan",
        robot: "deploy-agent",
        seen_ip: "198.51.100.90",
        first_ip: "203.0.113.155",
        inside_ip: "10.0.7.4",
        seen_host: "files-1.example.com",
        first_host: "kiosk-3.example.com",
        key: "AKIAEXAMPLE9ZT2",
        app: "PDF Tools Online",
        job: "copy-invoices",
        day: "2026-02-08",
    },
    Cast {
        user: "sven",
        other: "l.moreau",
        robot: "ci-runner",
        seen_ip: "192.0.2.14",
        first_ip: "198.51.100.201",
        inside_ip: "10.0.12.80",
        seen_host: "ledger.example.com",
        first_host: "wiki.example.com",
        key: "AKIAEXAMPLE1MB8",
        app: "Inbox Cleaner",
        job: "rotate-reports",
        day: "2026-03-02",
    },
    Cast {
        user: "grace.o",
        other: "ivan.petrov",
        robot: "release-user",
        seen_ip: "203.0.113.230",
        first_ip: "192.0.2.77",
        inside_ip: "10.0.5.66",
        seen_host: "vault.example.com",
        first_host: "print-4.example.com",
        key: "AKIAEXAMPLE6RC5",
        app: "Meeting Notes AI",
        job: "sync-stock",
        day: "2026-04-19",
    },
    Cast {
        user: "tariq",
        other: "nina.berg",
        robot: "image-builder",
        seen_ip: "198.51.100.8",
        first_ip: "203.0.113.99",
        inside_ip: "10.0.9.35",
        seen_host: "hr-app.example.com",
        first_host: "lab-7.example.com",
        key: "AKIAEXAMPLE3WD1",
        app: "Signature Maker",
        job: "send-payroll",
        day: "2026-05-27",
    },
];

/// All of one kind stand together.
#[must_use]
pub fn seeded_incidents() -> Vec<SeededIncident> {
    let kinds = kinds::ALL.iter();
    let incidents = kinds.flat_map(|kind| CASTS.iter().map(kind));
    incidents.collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::seeded_incidents;

    #[test]
    fn there_are_50_different_incidents_and_no_solution_knows_the_answer() {
        let incidents = seeded_incidents();
        let names: BTreeSet<&str> = incidents.iter().map(|it| it.name.as_str()).collect();
        assert_eq!((incidents.len(), names.len()), (50, 50));
        for incident in &incidents {
            assert!(
                !incident.solution.contains(&incident.must_name),
                "{}",
                incident.name
            );
            assert!(
                incident.root_cause.contains(&incident.must_name),
                "{}",
                incident.name
            );
        }
    }
}
