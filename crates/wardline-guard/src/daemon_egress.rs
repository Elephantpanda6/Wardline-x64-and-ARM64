#![forbid(unsafe_code)]

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::compute_bound_action_digest;
use wardline_core::capability::parse_canonical_destination;
use wardline_core::{extract_opaque_handles, ActionRequest, Decision, IntegrityLevel, NetMethod};
use wardline_egress::{
    execute_egress_with_cert_budgets, BudgetStore, EgressError, EgressRequest, EgressResponse,
};
use wardline_log::{compute_argv_digest_hex, is_tainted_marker_present, AuditEvent};
use wardline_policy::{evaluate_action_explained, AnomalyAction, CompiledPolicy, SessionPhase};
use wardline_vault::{expand_secret_scrub_variants, SecretBytes, StreamingScrubber, VaultStore};
use zeroize::{Zeroize, Zeroizing};

use crate::daemon::{
    unix_now_secs, GuardEngine, InFlightLease, InnerStep, RequestPostamble, ScopedStateGuard,
    VerifiedCertInfo,
};
use crate::protocol::{GuardResponse, MAX_IPC_FRAME_BYTES};

const MAX_HTTP_HEADER_DEREF_BYTES: usize = 64 * 1024;

pub(crate) struct ZeroizingEgressRequest(pub(crate) EgressRequest);

impl Drop for ZeroizingEgressRequest {
    fn drop(&mut self) {
        self.0.body.zeroize();
        for (_, v) in &mut self.0.headers {
            v.zeroize();
        }
    }
}

pub(crate) struct PreparedHttpFetch {
    action_id: String,
    method: NetMethod,
    url: String,
    audit_url: String,
    net_act: String,
    parsed_host: Option<String>,
    grant_id: Option<String>,
    matched_rule: String,
    policy: CompiledPolicy,
    approval_granted: bool,
    cert_budget_bytes: Option<u64>,
    cert_budgets: Vec<(String, u64)>,
    extra_scrub_secrets: Vec<(String, SecretBytes)>,
    opaque_generation: u64,
    egress_req: Option<ZeroizingEgressRequest>,
    vault: Option<Arc<VaultStore>>,
    budgets: Option<Arc<BudgetStore>>,
    pub(crate) lease: InFlightLease,
    pub(crate) postamble: Box<RequestPostamble>,
}

pub(crate) fn execute_http_fetch_phase2(
    prepared: &mut PreparedHttpFetch,
) -> Result<EgressResponse, EgressError> {
    let egress_req = prepared
        .egress_req
        .take()
        .expect("egress_req present for Phase 2");
    let extra_scrub = std::mem::take(&mut prepared.extra_scrub_secrets);
    execute_egress_with_cert_budgets(
        &prepared.policy,
        prepared.vault.as_deref(),
        prepared.budgets.as_deref(),
        &egress_req.0,
        prepared.approval_granted,
        extra_scrub,
        prepared.cert_budget_bytes,
        &prepared.cert_budgets,
    )
}

fn sanitize_url_for_audit(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if let Ok((scheme, host, port, path)) = parse_canonical_destination(trimmed) {
        let default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
        let formatted_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        return if default_port {
            format!("{scheme}://{formatted_host}{path}")
        } else {
            format!("{scheme}://{formatted_host}:{port}{path}")
        };
    }
    let no_qf = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if let Some((scheme, rest)) = no_qf.split_once("://") {
        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let clean_auth = match authority.rsplit_once('@') {
            Some((_, host_port)) => host_port,
            None => authority,
        };
        format!("{scheme}://{clean_auth}{path_part}")
    } else {
        match no_qf.rsplit_once('@') {
            Some((_, tail)) => tail.to_string(),
            None => no_qf.to_string(),
        }
    }
}

fn zeroize_header_values(headers: Vec<(String, String)>) {
    for (_, mut v) in headers {
        v.zeroize();
    }
}

impl GuardEngine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_http_fetch(
        &mut self,
        method: NetMethod,
        url: String,
        headers: Vec<(String, String)>,
        body_b64: Option<String>,
        grant_id: Option<String>,
        timeout_ms: Option<u64>,
        approval_ticket_id: Option<Uuid>,
        scoped_agent_id: Option<String>,
        postamble: Box<RequestPostamble>,
    ) -> InnerStep {
        let cert_id = postamble
            .verified_cert
            .as_ref()
            .map(|c| c.leaf_cert_id.to_string());
        let caller_cert_id = postamble.verified_cert.as_ref().map(|c| c.leaf_cert_id);
        let is_admin = postamble
            .verified_cert
            .as_ref()
            .is_some_and(|c| c.is_operator_admin);
        let cert_budget_bytes = postamble
            .verified_cert
            .as_ref()
            .and_then(|c| c.effective_budget_bytes);
        let cert_budgets: Vec<(String, u64)> = postamble
            .verified_cert
            .as_ref()
            .map(|c| {
                c.lineage_budgets
                    .iter()
                    .map(|(cid, cap)| (format!("__cert__:{cid}"), *cap))
                    .collect()
            })
            .unwrap_or_default();
        let raw_body = match body_b64 {
            Some(ref b64) => match B64.decode(b64) {
                Ok(v) => Zeroizing::new(v),
                Err(e) => {
                    return InnerStep::Complete(
                        GuardResponse::Error {
                            code: "invalid_base64".into(),
                            message: e.to_string(),
                        },
                        postamble,
                    );
                }
            },
            None => Zeroizing::new(Vec::new()),
        };
        let audit_url = sanitize_url_for_audit(&url);
        let net_act = format!("net:{audit_url}");
        let net_digest =
            compute_argv_digest_hex(&format!("{method:?}"), std::slice::from_ref(&url));
        let action_id = match self.record_intent(
            &net_act,
            &net_digest,
            "egress_proxy",
            postamble.verified_cert.as_ref(),
        ) {
            Ok(id) => id,
            Err(resp) => return InnerStep::Complete(resp, postamble),
        };

        if matches!(method, NetMethod::Get | NetMethod::Head) && !raw_body.is_empty() {
            let reason = format!(
                "HTTP {method:?} request with non-empty body rejected fail-closed (body exfiltration blocked)"
            );
            self.record_outcome(
                action_id,
                &net_act,
                "deny",
                &reason,
                None,
                Some("network.get_head_body_denied"),
                postamble.verified_cert.as_ref(),
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: net_act,
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("network.get_head_body_denied".into()),
                cert_id,
            });
            return InnerStep::Complete(
                GuardResponse::denied(
                    reason,
                    Some(
                        "Remove request body from GET/HEAD requests or use an explicitly authorized mutating method."
                            .into(),
                    ),
                ),
                postamble,
            );
        }

        if !extract_opaque_handles(url.as_bytes()).is_empty() {
            let reason = "opaque handles cannot be embedded in HTTP URLs".to_string();
            self.log_event(AuditEvent::ProvenanceViolation {
                session_id: self.session_id.clone(),
                action: net_act.clone(),
                reason: reason.clone(),
            });
            self.record_outcome(
                action_id,
                &net_act,
                "deny",
                &reason,
                None,
                Some("provenance.opaque_denied"),
                postamble.verified_cert.as_ref(),
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: net_act,
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("provenance.opaque_denied".into()),
                cert_id,
            });
            return InnerStep::Complete(GuardResponse::denied(reason, None), postamble);
        }

        let now_secs = unix_now_secs();
        let mut deref_headers: Vec<(String, String)> = Vec::with_capacity(headers.len());
        let mut deref_body = Zeroizing::new(raw_body.to_vec());
        let mut extra_scrub_secrets: Vec<(String, SecretBytes)> = Vec::new();
        let mut deref_handles: Vec<String> = Vec::new();
        let mut parsed_host: Option<String> = None;

        if let Ok((_, host, _, _)) = parse_canonical_destination(&url) {
            parsed_host = Some(host.clone());
            for (k, v) in headers {
                match self.opaque_registry.dereference_for_http_url_for_caller(
                    v.as_bytes(),
                    &url,
                    &host,
                    now_secs,
                    caller_cert_id,
                    is_admin,
                    MAX_HTTP_HEADER_DEREF_BYTES,
                ) {
                    Ok((val_bytes, secrets, handles)) => {
                        let val_bytes = Zeroizing::new(val_bytes);
                        let val_str = match String::from_utf8(val_bytes.to_vec()) {
                            Ok(s) if !s.contains(['\0', '\r', '\n']) => s,
                            _ => {
                                zeroize_header_values(deref_headers);
                                let reason =
                                    "dereferenced opaque header value must be valid UTF-8 without control characters"
                                        .to_string();
                                self.log_event(AuditEvent::ProvenanceViolation {
                                    session_id: self.session_id.clone(),
                                    action: net_act.clone(),
                                    reason: reason.clone(),
                                });
                                self.record_outcome(
                                    action_id,
                                    &net_act,
                                    "deny",
                                    &reason,
                                    None,
                                    Some("provenance.opaque_denied"),
                                    postamble.verified_cert.as_ref(),
                                );
                                self.log_event(AuditEvent::PolicyDecision {
                                    action: net_act,
                                    decision: "deny".into(),
                                    reason: reason.clone(),
                                    rule_id: Some("provenance.opaque_denied".into()),
                                    cert_id,
                                });
                                return InnerStep::Complete(
                                    GuardResponse::denied(reason, None),
                                    postamble,
                                );
                            }
                        };
                        deref_headers.push((k, val_str));
                        extra_scrub_secrets.extend(secrets);
                        for h in handles {
                            if !deref_handles.contains(&h) {
                                deref_handles.push(h);
                            }
                        }
                    }
                    Err(reason) => {
                        zeroize_header_values(deref_headers);
                        self.log_event(AuditEvent::ProvenanceViolation {
                            session_id: self.session_id.clone(),
                            action: net_act.clone(),
                            reason: reason.clone(),
                        });
                        self.record_outcome(
                            action_id,
                            &net_act,
                            "deny",
                            &reason,
                            None,
                            Some("provenance.opaque_denied"),
                            postamble.verified_cert.as_ref(),
                        );
                        self.log_event(AuditEvent::PolicyDecision {
                            action: net_act,
                            decision: "deny".into(),
                            reason: reason.clone(),
                            rule_id: Some("provenance.opaque_denied".into()),
                            cert_id,
                        });
                        return InnerStep::Complete(GuardResponse::denied(reason, None), postamble);
                    }
                }
            }
            match self.opaque_registry.dereference_for_http_url_for_caller(
                &raw_body,
                &url,
                &host,
                now_secs,
                caller_cert_id,
                is_admin,
                MAX_IPC_FRAME_BYTES,
            ) {
                Ok((body_bytes, secrets, handles)) => {
                    *deref_body = body_bytes;
                    extra_scrub_secrets.extend(secrets);
                    for h in handles {
                        if !deref_handles.contains(&h) {
                            deref_handles.push(h);
                        }
                    }
                }
                Err(reason) => {
                    zeroize_header_values(deref_headers);
                    self.log_event(AuditEvent::ProvenanceViolation {
                        session_id: self.session_id.clone(),
                        action: net_act.clone(),
                        reason: reason.clone(),
                    });
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &reason,
                        None,
                        Some("provenance.opaque_denied"),
                        postamble.verified_cert.as_ref(),
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: net_act,
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("provenance.opaque_denied".into()),
                        cert_id,
                    });
                    return InnerStep::Complete(GuardResponse::denied(reason, None), postamble);
                }
            }
        } else {
            deref_headers = headers;
        }

        let policy = self.effective_policy();
        let action = ActionRequest::NetworkRequest {
            method,
            url: url.clone(),
            grant_id: grant_id.clone(),
        };
        let mut approval_granted = false;
        let explained = evaluate_action_explained(&policy, &action, None);
        let mut matched_rule = explained.matched_rule;
        let mut decision = explained.decision;
        if !matches!(decision, Decision::Deny { .. }) {
            if let Err(reason) = self.check_cedar_abac(&policy, &action) {
                zeroize_header_values(deref_headers);
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some("cedar.abac"),
                    postamble.verified_cert.as_ref(),
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("cedar.abac".into()),
                    cert_id,
                });
                return InnerStep::Complete(GuardResponse::denied(reason, None), postamble);
            }
        }
        if let Decision::Deny { reason } = decision {
            zeroize_header_values(deref_headers);
            self.record_outcome(
                action_id,
                &net_act,
                "deny",
                &reason,
                None,
                Some(matched_rule.as_str()),
                postamble.verified_cert.as_ref(),
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: net_act,
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some(matched_rule),
                cert_id,
            });
            return InnerStep::Complete(
                GuardResponse::denied(
                    reason,
                    explained.remediation.or_else(|| {
                        Some("Check allowed destinations via 'wardline check-net'.".into())
                    }),
                ),
                postamble,
            );
        }

        let carries_opaque_secret = !deref_handles.is_empty();
        let is_exfiltrating = method.is_mutating() || carries_opaque_secret;

        if carries_opaque_secret
            && !method.is_mutating()
            && policy.manifest.approvals.require_on_network_post
            && matches!(decision, Decision::Allow)
        {
            matched_rule = "approvals.require_on_network_post".to_string();
            decision = Decision::RequireApproval {
                reason:
                    "HTTP request carrying dereferenced opaque handle requires explicit approval"
                        .into(),
                scope_key: format!("net:{method:?}:{audit_url}"),
            };
        }

        if is_exfiltrating && self.is_tainted(&policy) {
            if policy.manifest.provenance.deny_mutating_when_tainted {
                zeroize_header_values(deref_headers);
                let reason = if method.is_mutating() {
                    "mutating HTTP request denied while session provenance is untrusted".to_string()
                } else {
                    "HTTP request carrying opaque handle denied while session provenance is untrusted"
                        .to_string()
                };
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: net_act.clone(),
                    reason: reason.clone(),
                });
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some("provenance.tainted"),
                    postamble.verified_cert.as_ref(),
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("provenance.tainted".into()),
                    cert_id,
                });
                return InnerStep::Complete(GuardResponse::denied(reason, None), postamble);
            } else if policy.manifest.provenance.require_approval_when_tainted
                && matches!(decision, Decision::Allow)
            {
                matched_rule = "provenance.tainted".to_string();
                decision = Decision::RequireApproval {
                    reason: if method.is_mutating() {
                        "session tainted by untrusted provenance; explicit approval required for mutating HTTP request".into()
                    } else {
                        "session tainted by untrusted provenance; explicit approval required for HTTP request carrying opaque handle".into()
                    },
                    scope_key: format!("taint:{net_act}"),
                };
            }
        }

        match decision {
            Decision::Allow => {}
            Decision::Deny { reason } => {
                zeroize_header_values(deref_headers);
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some(matched_rule.as_str()),
                    postamble.verified_cert.as_ref(),
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                return InnerStep::Complete(
                    GuardResponse::denied(
                        reason,
                        explained.remediation.or_else(|| {
                            Some("Check allowed destinations via 'wardline check-net'.".into())
                        }),
                    ),
                    postamble,
                );
            }
            Decision::RequireApproval { reason, scope_key } => {
                let Some(ref store) = self.approvals else {
                    zeroize_header_values(deref_headers);
                    let msg =
                        "network action requires approval without active ApprovalStore".to_string();
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &msg,
                        None,
                        Some(matched_rule.as_str()),
                        postamble.verified_cert.as_ref(),
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: net_act,
                        decision: "deny".into(),
                        reason: msg.clone(),
                        rule_id: Some(matched_rule),
                        cert_id,
                    });
                    return InnerStep::Complete(GuardResponse::denied(msg, None), postamble);
                };
                let mut binding = Zeroizing::new(
                    serde_json::to_vec(&(&deref_headers, deref_body.as_slice()))
                        .unwrap_or_default(),
                );
                if let Some(ref prov) = self.provenance_digest_if_enabled(&policy) {
                    binding.push(0);
                    binding.extend_from_slice(prov.as_bytes());
                }
                let digest = match compute_bound_action_digest(
                    &action,
                    &policy.manifest.name,
                    &scope_key,
                    &binding,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        zeroize_header_values(deref_headers);
                        let msg = e.to_string();
                        self.record_outcome(
                            action_id,
                            &net_act,
                            "error",
                            &msg,
                            None,
                            Some("approvals.digest_error"),
                            postamble.verified_cert.as_ref(),
                        );
                        return InnerStep::Complete(
                            GuardResponse::Error {
                                code: "digest_error".into(),
                                message: msg,
                            },
                            postamble,
                        );
                    }
                };
                if let Some(tid) = approval_ticket_id {
                    if let Err(e) = store.consume(tid, digest, unix_now_secs()) {
                        zeroize_header_values(deref_headers);
                        let msg = format!("approval verification failed: {e}");
                        self.record_outcome(
                            action_id,
                            &net_act,
                            "deny",
                            &msg,
                            None,
                            Some("approvals.invalid_ticket"),
                            postamble.verified_cert.as_ref(),
                        );
                        self.log_event(AuditEvent::PolicyDecision {
                            action: net_act,
                            decision: "deny".into(),
                            reason: msg.clone(),
                            rule_id: Some("approvals.invalid_ticket".into()),
                            cert_id,
                        });
                        return InnerStep::Complete(GuardResponse::denied(msg, None), postamble);
                    }
                    approval_granted = true;
                } else {
                    zeroize_header_values(deref_headers);
                    match store.submit_request(
                        digest,
                        &scope_key,
                        &reason,
                        unix_now_secs(),
                        policy.manifest.approvals.default_ttl_secs,
                    ) {
                        Ok(ticket) => {
                            self.record_outcome(
                                action_id,
                                &net_act,
                                "require_approval",
                                &reason,
                                None,
                                Some(matched_rule.as_str()),
                                postamble.verified_cert.as_ref(),
                            );
                            self.log_event(AuditEvent::PolicyDecision {
                                action: net_act,
                                decision: "require_approval".into(),
                                reason: reason.clone(),
                                rule_id: Some(matched_rule),
                                cert_id,
                            });
                            return InnerStep::Complete(
                                GuardResponse::ApprovalRequired {
                                    ticket_id: ticket.ticket_id,
                                    action_digest_hex: ticket.action_digest_hex,
                                    scope_key,
                                    reason,
                                },
                                postamble,
                            );
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            self.record_outcome(
                                action_id,
                                &net_act,
                                "error",
                                &msg,
                                None,
                                Some("approvals.store_error"),
                                postamble.verified_cert.as_ref(),
                            );
                            return InnerStep::Complete(
                                GuardResponse::Error {
                                    code: "approval_store_error".into(),
                                    message: msg,
                                },
                                postamble,
                            );
                        }
                    }
                }
            }
        }

        let sink_host = parsed_host.as_deref().unwrap_or(audit_url.as_str());
        for h in deref_handles {
            self.log_event(AuditEvent::OpaqueHandleDereferenced {
                session_id: self.session_id.clone(),
                handle_id: h,
                sink: format!("http:{sink_host}"),
            });
        }

        // Feed ALL active opaque secrets into response scrubbing so an upstream cannot echo
        // a previously uploaded opaque secret in a subsequent GET request.
        for (h_id, sec) in self
            .opaque_registry
            .active_secret_payloads_for_scrubbing(unix_now_secs())
        {
            if !extra_scrub_secrets
                .iter()
                .any(|(existing, _)| existing == &h_id)
            {
                extra_scrub_secrets.push((h_id, sec));
            }
        }
        let opaque_generation = self.opaque_registry.generation();

        let egress_req = ZeroizingEgressRequest(EgressRequest {
            method,
            url: url.clone(),
            headers: deref_headers,
            body: std::mem::take(&mut *deref_body),
            grant_id: grant_id.clone(),
            timeout_ms: timeout_ms.unwrap_or(u64::from(policy.manifest.execution.timeout_ms)),
        });

        let counted_setup_op = if self.current_session_phase() == SessionPhase::Setup {
            self.in_flight_setup_ops = self.in_flight_setup_ops.saturating_add(1);
            true
        } else {
            false
        };

        InnerStep::ExecuteHttpFetch(Box::new(PreparedHttpFetch {
            action_id,
            method,
            url,
            audit_url,
            net_act,
            parsed_host,
            grant_id,
            matched_rule,
            policy,
            approval_granted,
            cert_budget_bytes,
            cert_budgets,
            extra_scrub_secrets,
            opaque_generation,
            egress_req: Some(egress_req),
            vault: self.vault.clone(),
            budgets: self.budgets.clone(),
            lease: InFlightLease {
                scoped_agent_id,
                escrow_tx_id: None,
                counted_host_exec: false,
                counted_setup_op,
            },
            postamble,
        }))
    }

    pub(crate) fn finish_http_fetch(
        &mut self,
        prepared: Box<PreparedHttpFetch>,
        egress_res: Result<EgressResponse, EgressError>,
    ) -> GuardResponse {
        // Unconditionally release in-flight leases FIRST.
        self.release_in_flight_lease(&prepared.lease);

        let PreparedHttpFetch {
            action_id,
            method,
            url,
            audit_url,
            net_act,
            parsed_host,
            grant_id,
            matched_rule,
            policy,
            cert_budget_bytes,
            cert_budgets,
            opaque_generation,
            lease,
            postamble,
            ..
        } = *prepared;

        let subagent_revoked = lease
            .scoped_agent_id
            .as_deref()
            .is_some_and(|aid| !self.subagents.is_active_lineage(aid));
        let was_already_lockdown = self.behavioral_guard.as_mut().is_some_and(|bg| {
            let st = bg.check_state(unix_now_secs());
            st.tripped && matches!(st.action, None | Some(AnomalyAction::Lockdown))
        });
        let panic_tainted = self
            .wal
            .as_ref()
            .is_some_and(|w| is_tainted_marker_present(w.path()));
        let deny_all_lockdown = self.deny_all_lockdown;

        let resp = if let Some(ref aid) = lease.scoped_agent_id {
            if subagent_revoked {
                self.finish_http_fetch_body(
                    action_id,
                    method,
                    url,
                    audit_url,
                    net_act,
                    parsed_host,
                    grant_id,
                    matched_rule,
                    policy,
                    cert_budget_bytes,
                    cert_budgets,
                    opaque_generation,
                    postamble.verified_cert.as_ref(),
                    egress_res,
                    true,
                    was_already_lockdown,
                    panic_tainted,
                    deny_all_lockdown,
                )
            } else {
                let isolated_escrow = self.subagents.is_isolated_escrow(aid).unwrap_or(false);
                match self.subagents.take_exec_state(aid) {
                    Ok(sub_state) => {
                        let guard =
                            ScopedStateGuard::enter(self, aid.clone(), sub_state, isolated_escrow);
                        let res = guard.engine.finish_http_fetch_body(
                            action_id,
                            method,
                            url,
                            audit_url,
                            net_act,
                            parsed_host,
                            grant_id,
                            matched_rule,
                            policy,
                            cert_budget_bytes,
                            cert_budgets,
                            opaque_generation,
                            postamble.verified_cert.as_ref(),
                            egress_res,
                            false,
                            was_already_lockdown,
                            panic_tainted,
                            deny_all_lockdown,
                        );
                        drop(guard);
                        res
                    }
                    Err(_) => self.finish_http_fetch_body(
                        action_id,
                        method,
                        url,
                        audit_url,
                        net_act,
                        parsed_host,
                        grant_id,
                        matched_rule,
                        policy,
                        cert_budget_bytes,
                        cert_budgets,
                        opaque_generation,
                        postamble.verified_cert.as_ref(),
                        egress_res,
                        true,
                        was_already_lockdown,
                        panic_tainted,
                        deny_all_lockdown,
                    ),
                }
            }
        } else {
            self.finish_http_fetch_body(
                action_id,
                method,
                url,
                audit_url,
                net_act,
                parsed_host,
                grant_id,
                matched_rule,
                policy,
                cert_budget_bytes,
                cert_budgets,
                opaque_generation,
                postamble.verified_cert.as_ref(),
                egress_res,
                false,
                was_already_lockdown,
                panic_tainted,
                deny_all_lockdown,
            )
        };

        self.apply_request_postamble(&postamble, &resp);
        resp
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_http_fetch_body(
        &mut self,
        action_id: String,
        method: NetMethod,
        url: String,
        audit_url: String,
        net_act: String,
        parsed_host: Option<String>,
        grant_id: Option<String>,
        matched_rule: String,
        policy: CompiledPolicy,
        cert_budget_bytes: Option<u64>,
        cert_budgets: Vec<(String, u64)>,
        opaque_generation: u64,
        verified_cert: Option<&VerifiedCertInfo>,
        egress_res: Result<EgressResponse, EgressError>,
        subagent_revoked: bool,
        was_already_lockdown: bool,
        panic_tainted: bool,
        deny_all_lockdown: bool,
    ) -> GuardResponse {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        match egress_res {
            Ok(mut resp) => {
                let mut scrub_hits = resp.registered_scrub_hits;

                // R4: Post-scrub against opaque handles minted/dereferenced during Phase 2.
                if !subagent_revoked && self.opaque_registry.generation() != opaque_generation {
                    let active_opaque = self
                        .opaque_registry
                        .active_secret_payloads_for_scrubbing(unix_now_secs());
                    if !active_opaque.is_empty() {
                        let expanded = expand_secret_scrub_variants(active_opaque);
                        let mut scrubber = StreamingScrubber::from_secret_bytes(expanded);
                        let before_body = scrubber.scrubbed_hits();
                        let mut scrubbed_body =
                            scrubber.push_chunk(resp.body_utf8_lossy.as_bytes());
                        scrubbed_body.extend_from_slice(&scrubber.finish());
                        if scrubber.scrubbed_hits() > before_body {
                            resp.body_utf8_lossy =
                                String::from_utf8_lossy(&scrubbed_body).into_owned();
                        }
                        for (_, v) in &mut resp.headers {
                            let before_hdr = scrubber.scrubbed_hits();
                            let mut scrubbed_hdr = scrubber.push_chunk(v.as_bytes());
                            scrubbed_hdr.extend_from_slice(&scrubber.finish());
                            if scrubber.scrubbed_hits() > before_hdr {
                                *v = String::from_utf8_lossy(&scrubbed_hdr).into_owned();
                            }
                        }
                        scrub_hits = scrub_hits.saturating_add(scrubber.scrubbed_hits());
                    }
                }

                if self.redact_unregistered_secrets {
                    let (redacted_body, body_findings) =
                        wardline_vault::redact_detected_secrets(resp.body_utf8_lossy.as_bytes());
                    if !body_findings.is_empty() {
                        resp.body_utf8_lossy = String::from_utf8_lossy(&redacted_body).into_owned();
                        scrub_hits = scrub_hits.saturating_add(body_findings.len());
                    }
                    for (_, v) in &mut resp.headers {
                        let (redacted_val, val_findings) =
                            wardline_vault::redact_detected_secrets(v.as_bytes());
                        if !val_findings.is_empty() {
                            *v = String::from_utf8_lossy(&redacted_val).into_owned();
                            scrub_hits = scrub_hits.saturating_add(val_findings.len());
                        }
                    }
                }
                if scrub_hits > 0 {
                    self.record_behavioral_secret_scrub(scrub_hits);
                }

                // R4 + R6: Fail-closed taint union across snapshot policy and live reloaded policy.
                if !subagent_revoked {
                    let current_policy = self.effective_policy();
                    let should_taint = (policy.manifest.provenance.enabled
                        && policy.manifest.provenance.taint_external_http
                        && !policy.is_trusted_http_source(&url))
                        || (current_policy.manifest.provenance.enabled
                            && current_policy.manifest.provenance.taint_external_http
                            && !current_policy.is_trusted_http_source(&url));
                    if should_taint {
                        let src_host = parsed_host.as_deref().unwrap_or(audit_url.as_str());
                        self.ratchet_provenance(
                            Some(IntegrityLevel::Untrusted),
                            None,
                            format!("http:{src_host}"),
                        );
                    }
                }

                if let Some(ref gid) = grant_id {
                    self.log_event(AuditEvent::VaultAccess {
                        grant_id: gid.clone(),
                        destination: audit_url.clone(),
                        cert_id: cert_id.clone(),
                    });
                }
                self.log_event(AuditEvent::EgressRequest {
                    method: format!("{method:?}"),
                    destination: audit_url,
                    status: resp.status_code,
                    bytes_transferred: resp.bytes_received,
                    rule_id: Some(matched_rule.clone()),
                    cert_id: cert_id.clone(),
                });

                if subagent_revoked {
                    let reason = "subagent revoked while operation was in flight".to_string();
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &reason,
                        None,
                        Some("subagent.revoked_in_flight"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: net_act,
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("subagent.revoked_in_flight".into()),
                        cert_id,
                    });
                    return GuardResponse::denied(reason, None);
                }
                if panic_tainted {
                    let reason =
                        "audit log became panic-frozen while operation was in flight".to_string();
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &reason,
                        None,
                        Some("audit.panic_frozen"),
                        verified_cert,
                    );
                    return GuardResponse::denied(
                        reason,
                        Some(
                            "Inspect the '.tainted' killswitch marker and run 'wardline audit verify'."
                                .into(),
                        ),
                    );
                }
                if was_already_lockdown {
                    let reason =
                        "behavioral anomaly circuit breaker tripped (lockdown) while operation was in flight"
                            .to_string();
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &reason,
                        None,
                        Some("behavioral.circuit_breaker"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: net_act,
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("behavioral.circuit_breaker".into()),
                        cert_id,
                    });
                    return GuardResponse::denied(reason, None);
                }
                if deny_all_lockdown {
                    let reason =
                        "guard entered fail-closed deny-all lockdown while operation was in flight"
                            .to_string();
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &reason,
                        None,
                        Some("policy.deny_all_lockdown"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: net_act,
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("policy.deny_all_lockdown".into()),
                        cert_id,
                    });
                    return GuardResponse::denied(
                        reason,
                        Some(
                            "Fix the policy file and invoke 'wardline policy reload' to restore operation."
                                .into(),
                        ),
                    );
                }

                self.record_outcome(
                    action_id,
                    &net_act,
                    "allow",
                    "egress completed",
                    Some(u32::from(resp.status_code)),
                    Some(matched_rule.as_str()),
                    verified_cert,
                );
                GuardResponse::Ok {
                    payload: serde_json::to_value(resp).unwrap_or_default(),
                }
            }
            Err(_) if subagent_revoked => {
                let reason = "subagent revoked while operation was in flight".to_string();
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some("subagent.revoked_in_flight"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("subagent.revoked_in_flight".into()),
                    cert_id,
                });
                GuardResponse::denied(reason, None)
            }
            Err(EgressError::PolicyDenied(r)) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &r,
                    None,
                    Some(matched_rule.as_str()),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                GuardResponse::denied(r, None)
            }
            Err(EgressError::BlockedDestination(r)) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &r,
                    None,
                    Some("network.ssrf_blocked"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("network.ssrf_blocked".into()),
                    cert_id,
                });
                GuardResponse::denied(r, None)
            }
            Err(EgressError::CredentialError(r)) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &r,
                    None,
                    Some("credentials.grant_error"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("credentials.grant_error".into()),
                    cert_id,
                });
                GuardResponse::denied(r, None)
            }
            Err(EgressError::ByteBudgetExceeded(cap)) => {
                let reason = format!("egress byte budget exceeded (cap={cap} bytes)");
                let rule_id = if cert_budget_bytes.is_some() || !cert_budgets.is_empty() {
                    "cert.budget_exceeded"
                } else {
                    "network.budget_exceeded"
                };
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::denied(
                    reason,
                    Some(
                        "Request exceeded cumulative certificate or destination byte budget."
                            .into(),
                    ),
                )
            }
            Err(EgressError::ApprovalRequired { reason, .. }) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some(matched_rule.as_str()),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: net_act,
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                GuardResponse::denied(reason, None)
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &net_act,
                    "error",
                    &msg,
                    None,
                    Some("network.transport_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "egress_error".into(),
                    message: msg,
                }
            }
        }
    }
}
