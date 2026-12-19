#![forbid(unsafe_code)]

pub mod budgets;
pub mod client;
pub mod proxy;
pub mod ssrf;
pub mod stream;

pub use budgets::{BudgetStore, GLOBAL_BUDGET_KEY};
/// Alias for [`BudgetStore`] for callers referencing the durable egress budget tracker.
pub type BudgetTracker = BudgetStore;
pub use client::{
    decode_chunked_body, execute_egress_request, execute_egress_request_bounded,
    execute_egress_request_full, execute_egress_request_with_budgets,
    execute_egress_with_cert_budgets, validate_response_encoding_headers, EgressClient,
    EgressRequest, EgressResponse,
};
pub use proxy::{
    start_egress_proxy, EgressProxyHandle, ProxyConfig, ProxyStats, ProxyStatsSnapshot,
};
pub use ssrf::{resolve_and_pin_addresses, validate_host_name, validate_ip_addr};
pub use stream::{SseEvent, SseFetchResult, SseParser, StreamScrubber};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum EgressError {
    #[error("destination blocked by egress guard: {0}")]
    BlockedDestination(String),
    #[error("policy denied request: {0}")]
    PolicyDenied(String),
    #[error("human approval required (scope: {scope_key}): {reason}")]
    ApprovalRequired { reason: String, scope_key: String },
    #[error("credential grant scope mismatch or unavailable: {0}")]
    CredentialError(String),
    #[error("response exceeded max_bytes_per_request cap of {0} bytes")]
    ByteBudgetExceeded(u64),
    #[error("scrubbed response body exceeded maximum allowed size of {0} bytes")]
    ResponseTooLarge(u64),
    #[error("TLS or network transport error: {0}")]
    Transport(String),
}
