#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::compute_bound_action_digest;
use wardline_core::capability::parse_canonical_destination;
use wardline_core::{extract_opaque_handles, ActionRequest, Decision, IntegrityLevel, NetMethod};
use wardline_egress::{execute_egress_with_cert_budgets, EgressError, EgressRequest};
use wardline_log::{compute_argv_digest_hex, AuditEvent};
use wardline_policy::evaluate_action_explained;
use wardline_vault::SecretBytes;
use zeroize::{Zeroize, Zeroizing};

use crate::daemon::{unix_now_secs, GuardEngine, VerifiedCertInfo};
use crate::protocol::GuardResponse;

impl GuardEngine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_http_fetch(
        &mut self,
        method: NetMethod,
        url: String,
        headers: Vec<(String, String)>,
        body_b64: Option<String>,
        grant_id: Option<String>,
        timeout_ms: Option<u64>,
        approval_ticket_id: Option<Uuid>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let cert_budget_bytes = verified_cert.and_then(|c| c.effective_budget_bytes);
        let cert_budgets: Vec<(String, u64)> = verified_cert
            .map(|c| {
                c.lineage_budgets
                    .iter()
                    .map(|(cid, cap)| (format!("__cert__:{cid}"), *cap))
                    .collect()
            })
            .unwrap_or_default();
        let net_act = format!("net:{url}");
        let net_digest =
            compute_argv_digest_hex(&format!("{method:?}"), std::slice::from_ref(&url));
        let action_id =
            match self.record_intent(&net_act, &net_digest, "egress_proxy", verified_cert) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
        let raw_body = match body_b64 {
            Some(ref b64) => match B64.decode(b64) {
                Ok(v) => Zeroizing::new(v),
                Err(e) => {
                    return GuardResponse::Error {
                        code: "invalid_base64".into(),
                        message: e.to_string(),
                    }
                }
            },
            None => Zeroizing::new(Vec::new()),
        };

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
                verified_cert,
            );
            return GuardResponse::denied(reason, None);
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
                match self
                    .opaque_registry
                    .dereference_for_http_host(v.as_bytes(), &host, now_secs)
                {
                    Ok((val_bytes, secrets, handles)) => {
                        let val_bytes = Zeroizing::new(val_bytes);
                        let val_str = match String::from_utf8(val_bytes.to_vec()) {
                            Ok(s) if !s.contains(['\0', '\r', '\n']) => s,
                            _ => {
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
                                    verified_cert,
                                );
                                return GuardResponse::denied(reason, None);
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
                            verified_cert,
                        );
                        return GuardResponse::denied(reason, None);
                    }
                }
            }
            match self
                .opaque_registry
                .dereference_for_http_host(&raw_body, &host, now_secs)
            {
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
                        verified_cert,
                    );
                    return GuardResponse::denied(reason, None);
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
                for (_, mut v) in deref_headers {
                    v.zeroize();
                }
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some("cedar.abac"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("cedar.abac".into()),
                    cert_id,
                });
                return GuardResponse::denied(reason, None);
            }
        }
        if let Decision::Deny { reason } = decision {
            for (_, mut v) in deref_headers {
                v.zeroize();
            }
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
                action: format!("net:{url}"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some(matched_rule),
                cert_id,
            });
            return GuardResponse::denied(
                reason,
                explained.remediation.or_else(|| {
                    Some("Check allowed destinations via 'wardline check-net'.".into())
                }),
            );
        }

        if method.is_mutating() && self.is_tainted(&policy) {
            if policy.manifest.provenance.deny_mutating_when_tainted {
                for (_, mut v) in deref_headers {
                    v.zeroize();
                }
                let reason = "mutating HTTP request denied while session provenance is untrusted"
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
                    Some("provenance.tainted"),
                    verified_cert,
                );
                return GuardResponse::denied(reason, None);
            } else if policy.manifest.provenance.require_approval_when_tainted
                && matches!(decision, Decision::Allow)
            {
                matched_rule = "provenance.tainted".to_string();
                decision = Decision::RequireApproval {
                    reason: "session tainted by untrusted provenance; explicit approval required for mutating HTTP request".into(),
                    scope_key: format!("taint:{net_act}"),
                };
            }
        }

        match decision {
            Decision::Allow => {}
            Decision::Deny { reason } => {
                for (_, mut v) in deref_headers {
                    v.zeroize();
                }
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
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                return GuardResponse::denied(
                    reason,
                    explained.remediation.or_else(|| {
                        Some("Check allowed destinations via 'wardline check-net'.".into())
                    }),
                );
            }
            Decision::RequireApproval { reason, scope_key } => {
                let Some(ref store) = self.cfg.approvals else {
                    for (_, mut v) in deref_headers {
                        v.zeroize();
                    }
                    let msg =
                        "network action requires approval without active ApprovalStore".to_string();
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &msg,
                        None,
                        Some(matched_rule.as_str()),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: format!("net:{url}"),
                        decision: "deny".into(),
                        reason: msg.clone(),
                        rule_id: Some(matched_rule),
                        cert_id,
                    });
                    return GuardResponse::denied(msg, None);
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
                        for (_, mut v) in deref_headers {
                            v.zeroize();
                        }
                        return GuardResponse::Error {
                            code: "digest_error".into(),
                            message: e.to_string(),
                        };
                    }
                };
                if let Some(tid) = approval_ticket_id {
                    if let Err(e) = store.consume(tid, digest, unix_now_secs()) {
                        for (_, mut v) in deref_headers {
                            v.zeroize();
                        }
                        let msg = format!("approval verification failed: {e}");
                        self.record_outcome(
                            action_id,
                            &net_act,
                            "deny",
                            &msg,
                            None,
                            Some("approvals.invalid_ticket"),
                            verified_cert,
                        );
                        self.log_event(AuditEvent::PolicyDecision {
                            action: format!("net:{url}"),
                            decision: "deny".into(),
                            reason: msg.clone(),
                            rule_id: Some("approvals.invalid_ticket".into()),
                            cert_id,
                        });
                        return GuardResponse::denied(msg, None);
                    }
                    approval_granted = true;
                } else {
                    for (_, mut v) in deref_headers {
                        v.zeroize();
                    }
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
                                verified_cert,
                            );
                            self.log_event(AuditEvent::PolicyDecision {
                                action: format!("net:{url}"),
                                decision: "require_approval".into(),
                                reason: reason.clone(),
                                rule_id: Some(matched_rule),
                                cert_id,
                            });
                            return GuardResponse::ApprovalRequired {
                                ticket_id: ticket.ticket_id,
                                action_digest_hex: ticket.action_digest_hex,
                                scope_key,
                                reason,
                            };
                        }
                        Err(e) => {
                            return GuardResponse::Error {
                                code: "approval_store_error".into(),
                                message: e.to_string(),
                            }
                        }
                    }
                }
            }
        }

        let sink_host = parsed_host.as_deref().unwrap_or(url.as_str());
        for h in deref_handles {
            self.log_event(AuditEvent::OpaqueHandleDereferenced {
                session_id: self.session_id.clone(),
                handle_id: h,
                sink: format!("http:{sink_host}"),
            });
        }

        let mut egress_req = EgressRequest {
            method,
            url: url.clone(),
            headers: deref_headers,
            body: std::mem::take(&mut *deref_body),
            grant_id: grant_id.clone(),
            timeout_ms: timeout_ms.unwrap_or(u64::from(policy.manifest.execution.timeout_ms)),
        };

        let had_registered_scrub = self.cfg.vault.is_some() || !extra_scrub_secrets.is_empty();

        let egress_res = execute_egress_with_cert_budgets(
            &policy,
            self.cfg.vault.as_ref(),
            self.cfg.budgets.as_ref(),
            &egress_req,
            approval_granted,
            extra_scrub_secrets,
            cert_budget_bytes,
            &cert_budgets,
        );
        egress_req.body.zeroize();
        for (_, mut v) in egress_req.headers {
            v.zeroize();
        }

        match egress_res {
            Ok(mut resp) => {
                let mut scrub_hits = 0usize;
                if had_registered_scrub {
                    scrub_hits = scrub_hits.saturating_add(
                        resp.body_utf8_lossy.matches("[WARDLINE_REDACTED:").count(),
                    );
                    for (k, v) in &resp.headers {
                        scrub_hits = scrub_hits
                            .saturating_add(k.matches("[WARDLINE_REDACTED:").count())
                            .saturating_add(v.matches("[WARDLINE_REDACTED:").count());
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
                if policy.manifest.provenance.enabled
                    && policy.manifest.provenance.taint_external_http
                    && !policy.is_trusted_http_source(&url)
                {
                    let src_host = parsed_host.as_deref().unwrap_or(url.as_str());
                    self.ratchet_provenance(
                        Some(IntegrityLevel::Untrusted),
                        None,
                        format!("http:{src_host}"),
                    );
                }
                if let Some(ref gid) = grant_id {
                    self.log_event(AuditEvent::VaultAccess {
                        grant_id: gid.clone(),
                        destination: url.clone(),
                        cert_id: cert_id.clone(),
                    });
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
                self.log_event(AuditEvent::EgressRequest {
                    method: format!("{method:?}"),
                    destination: url,
                    status: resp.status_code,
                    bytes_transferred: resp.bytes_received,
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                GuardResponse::Ok {
                    payload: serde_json::to_value(resp).unwrap_or_default(),
                }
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
                    action: format!("net:{url}"),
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
                    action: format!("net:{url}"),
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
                    action: format!("net:{url}"),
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
                    action: format!("net:{url}"),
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
