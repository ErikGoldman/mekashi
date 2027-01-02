use siem_contracts::decisions::{ModelCandidate, ModelFacts, Task};
use siem_contracts::{ModelFeature, ModelRequest, ModelTask, RegisteredModel};

use crate::question::{Question, tokens};

/// A model that is assigned to the task of a call.
pub struct Candidate {
    pub model: RegisteredModel,
    pub is_down: bool,
}

pub fn facts(request: &ModelRequest, question: &Question, candidates: &[Candidate]) -> ModelFacts {
    ModelFacts {
        task: task(request.purpose),
        input_tokens: question.most_input_tokens(),
        output_tokens: question.max_output_tokens,
        max_cost_microusd: *request.max_cost_microusd,
        models: candidates
            .iter()
            .map(|candidate| ModelCandidate {
                is_down: candidate.is_down,
                ..abilities(&candidate.model)
            })
            .collect(),
    }
}

pub fn abilities(model: &RegisteredModel) -> ModelCandidate {
    ModelCandidate {
        enabled: model.enabled,
        may_receive_log_content: model.may_receive_log_content,
        has_structured_output: model.features.contains(&ModelFeature::StructuredOutput),
        has_tool_use: model.features.contains(&ModelFeature::ToolUse),
        is_down: false,
        context_limit_tokens: tokens(model.context_limit_tokens),
        input_microusd_per_million_tokens: *model.input_microusd_per_million_tokens,
        output_microusd_per_million_tokens: *model.output_microusd_per_million_tokens,
    }
}

pub fn task(task: ModelTask) -> Task {
    match task {
        ModelTask::ParserRepair => Task::ParserRepair,
        ModelTask::GroupReview => Task::GroupReview,
        ModelTask::InvestigateSimple => Task::InvestigateSimple,
        ModelTask::InvestigateComplex => Task::InvestigateComplex,
        ModelTask::DraftAlertPayload => Task::DraftAlertPayload,
        ModelTask::ParserReview => Task::ParserReview,
        ModelTask::RuleWriting => Task::RuleWriting,
        ModelTask::LogExamples => Task::LogExamples,
    }
}
