use async_trait::async_trait;
use serde_json::{Map, Value};
use siem_contracts::{Microusd, RegisteredModel};

use crate::Question;

/// Whoever runs a model, for example a company with an API.
#[async_trait]
pub trait ModelProvider: Send + Sync {
    /// Sends the question once. Whoever tries again without saying so hides a payment.
    async fn ask(
        &self,
        model: &RegisteredModel,
        credential: &str,
        question: &Question,
    ) -> ProviderAnswer;
}

#[derive(Clone, Debug)]
pub enum ProviderAnswer {
    Output {
        output: Map<String, Value>,
        usage: Usage,
    },
    /// It was paid, but there is nothing to use.
    NoOutput { reason: String, usage: Usage },
    /// Nothing was paid.
    Down { reason: String },
    /// The question was sent, and nobody knows whether it was paid.
    Lost { reason: String },
}

#[derive(Clone, Copy, Debug)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

impl Usage {
    /// Rounded up.
    pub(crate) fn cost(self, model: &RegisteredModel) -> Microusd {
        const TOKENS_PER_PRICE: u128 = 1_000_000;
        let price = |tokens: u64, price: Microusd| u128::from(tokens) * u128::from(*price);
        let total = price(self.input_tokens, model.input_microusd_per_million_tokens)
            + price(self.output_tokens, model.output_microusd_per_million_tokens);
        Microusd(u64::try_from(total.div_ceil(TOKENS_PER_PRICE)).unwrap_or(u64::MAX))
    }
}
