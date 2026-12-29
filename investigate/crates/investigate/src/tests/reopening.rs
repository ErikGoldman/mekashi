//! What happens to a new signal of a closed case if an investigator looks at the worst moment.

use super::*;
use siem_contracts::decisions::{
    CaseDecision, CaseFacts, CaseStatusRule, DecisionProgram, ProgramFailure,
};

/// An investigator takes a turn just before the case is opened again.
struct InterruptedRule {
    world: Arc<World>,
    rule: Arc<dyn DecisionProgram<CaseStatusRule>>,
}

#[async_trait]
impl DecisionProgram<CaseStatusRule> for InterruptedRule {
    async fn ask(&self, facts: &CaseFacts) -> std::result::Result<CaseDecision, ProgramFailure> {
        self.world.investigate().await;
        self.rule.ask(facts).await
    }
}

#[tokio::test]
async fn an_investigator_that_sees_the_case_closed_does_not_drop_the_new_signal() {
    let world = Arc::new(World::new());
    world.ask(&case(1, &[1])).await;
    let verdict = verdict(&case(1, &[1]), 1, &NOW.parse().unwrap());
    world.statuses().judge(&verdict).await.unwrap();

    let statuses = world.statuses();
    let intake = CaseIntake {
        statuses: CaseStatuses {
            program: Arc::new(InterruptedRule {
                world: world.clone(),
                rule: statuses.program.clone(),
            }),
            ..statuses
        },
        ..world.intake()
    };
    let request = case(1, &[1, 2]);
    world.plan_first_query(&request);
    let body = serde_json::to_string(&request).unwrap();
    world.case_requests.send(&body).await.unwrap();
    world.case_requests.deliver(&intake, 1).await.unwrap();
    assert!(world.model.asked().is_empty());

    world.clock.advance_ms(HOUR_MS);
    world.model.plan([reports(None, &[0])]);
    assert_eq!(world.investigate().await.finished, 1);
    assert_eq!(world.model.asked().len(), 1);
}
