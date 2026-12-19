#![forbid(unsafe_code)]

//! Sliding-window behavioral anomaly circuit breaker for agent execution sessions.
//!
//! Tracks recent policy denials and secret-scrubbing hits inside separate bounded ring buffers
//! (`MAX_EVENTS = 1024` each) to prevent memory exhaustion and cross-class eviction while
//! detecting four anomaly classes:
//! - Total deny bursts (`DenyBurst`)
//! - Runaway identical retry loops (`IdenticalDenyLoop`)
//! - SSRF / exfiltration host spraying (`HostSpray`)
//! - Repeated secret exfiltration attempts (`SecretLeakBurst`)
//!
//! Clock skew safety: pushed events and sliding-window age checks are anchored to a monotonic
//! high-water timestamp (`eff_ts = now_unix_s.max(high_water_unix_s)`), cooldown deadlines use
//! `saturating_add`, and active cooldowns are never shortened or bypassed on backward clock jumps.

use std::collections::{HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Hard cap on buffered sliding-window events to prevent memory DoS.
pub const MAX_EVENTS: usize = 1024;

/// Hard cap on stored UTF-8 string bytes per event field (`action_key` / `denied_host`).
const MAX_EVENT_STRING_BYTES: usize = 512;

/// Enforcement action taken when the behavioral circuit breaker trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyAction {
    EscalateToApproval,
    #[default]
    Lockdown,
}

impl fmt::Display for AnomalyAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EscalateToApproval => f.write_str("escalate_to_approval"),
            Self::Lockdown => f.write_str("lockdown"),
        }
    }
}

/// Threshold and cooldown configuration for [`BehavioralGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BehavioralConfig {
    pub window_secs: u64,
    pub max_denies_in_window: usize,
    pub max_identical_denies_in_window: usize,
    pub max_distinct_denied_hosts_in_window: usize,
    pub max_secret_scrub_hits_in_window: usize,
    pub cooldown_secs: u64,
    pub trip_action: AnomalyAction,
}

impl Default for BehavioralConfig {
    fn default() -> Self {
        Self {
            window_secs: 60,
            max_denies_in_window: 10,
            max_identical_denies_in_window: 4,
            max_distinct_denied_hosts_in_window: 5,
            max_secret_scrub_hits_in_window: 3,
            cooldown_secs: 120,
            trip_action: AnomalyAction::Lockdown,
        }
    }
}

/// Root-cause classification explaining why [`BehavioralGuard`] tripped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyTripReason {
    DenyBurst {
        count: usize,
        limit: usize,
    },
    IdenticalDenyLoop {
        action_key: String,
        count: usize,
        limit: usize,
    },
    HostSpray {
        distinct_hosts: usize,
        limit: usize,
    },
    SecretLeakBurst {
        hits: usize,
        limit: usize,
    },
}

impl fmt::Display for AnomalyTripReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DenyBurst { count, limit } => {
                write!(f, "deny burst ({count}/{limit} denials in sliding window)")
            }
            Self::IdenticalDenyLoop {
                action_key,
                count,
                limit,
            } => write!(
                f,
                "identical deny loop on '{action_key}' ({count}/{limit} denials in sliding window)"
            ),
            Self::HostSpray {
                distinct_hosts,
                limit,
            } => write!(
                f,
                "denied host spray ({distinct_hosts}/{limit} distinct hosts in sliding window)"
            ),
            Self::SecretLeakBurst { hits, limit } => write!(
                f,
                "secret leak burst ({hits}/{limit} scrub hits in sliding window)"
            ),
        }
    }
}

/// Point-in-time status snapshot returned by [`BehavioralGuard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehavioralStatus {
    pub tripped: bool,
    pub action: Option<AnomalyAction>,
    pub reason: Option<AnomalyTripReason>,
    pub cooldown_until_unix_s: Option<u64>,
    pub recent_denies: usize,
    pub recent_scrub_hits: usize,
}

#[derive(Debug, Clone)]
struct DenyEvent {
    timestamp_unix_s: u64,
    action_key: String,
    denied_host: Option<String>,
}

#[derive(Debug, Clone)]
struct ScrubEvent {
    timestamp_unix_s: u64,
    hits: usize,
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn normalize_action_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_EVENT_STRING_BYTES));
    let mut prev_ws = false;
    for ch in raw.trim().chars() {
        let next = if ch.is_ascii_whitespace() {
            if prev_ws {
                continue;
            }
            prev_ws = true;
            ' '
        } else {
            prev_ws = false;
            ch.to_ascii_lowercase()
        };
        if out.len() + next.len_utf8() > MAX_EVENT_STRING_BYTES {
            break;
        }
        out.push(next);
    }
    out
}

fn normalize_denied_host(host: &str) -> Option<String> {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some(truncate_utf8(&clean, MAX_EVENT_STRING_BYTES))
    }
}

/// Bounded sliding-window behavioral circuit breaker.
#[derive(Debug, Clone)]
pub struct BehavioralGuard {
    config: BehavioralConfig,
    deny_events: VecDeque<DenyEvent>,
    scrub_events: VecDeque<ScrubEvent>,
    tripped_reason: Option<AnomalyTripReason>,
    cooldown_until_unix_s: Option<u64>,
    high_water_unix_s: u64,
}

impl Default for BehavioralGuard {
    fn default() -> Self {
        Self::new(BehavioralConfig::default())
    }
}

impl BehavioralGuard {
    /// Creates a new circuit breaker with the supplied configuration.
    pub fn new(config: BehavioralConfig) -> Self {
        Self {
            config,
            deny_events: VecDeque::new(),
            scrub_events: VecDeque::new(),
            tripped_reason: None,
            cooldown_until_unix_s: None,
            high_water_unix_s: 0,
        }
    }

    /// Returns a reference to the guard's active configuration.
    pub fn config(&self) -> &BehavioralConfig {
        &self.config
    }

    /// Evaluates current state at `now_unix_s`, automatically expiring any elapsed cooldown
    /// once `now_unix_s >= cooldown_until_unix_s` and pruning events outside `window_secs`.
    pub fn check_state(&mut self, now_unix_s: u64) -> BehavioralStatus {
        let _ = self.update_clock_and_prune(now_unix_s);
        self.status_snapshot()
    }

    /// Records a policy denial event (`action_key` and optional `denied_host`) and trips
    /// the circuit breaker if any denial anomaly threshold is reached.
    pub fn record_deny(
        &mut self,
        now_unix_s: u64,
        action_key: &str,
        denied_host: Option<&str>,
    ) -> BehavioralStatus {
        let eff_ts = self.update_clock_and_prune(now_unix_s);
        let key = normalize_action_key(action_key);
        let norm_host = denied_host.and_then(normalize_denied_host);

        self.push_deny_event(DenyEvent {
            timestamp_unix_s: eff_ts,
            action_key: key.clone(),
            denied_host: norm_host,
        });

        if self.tripped_reason.is_some() {
            return self.status_snapshot();
        }
        if let Some(reason) = self.evaluate_deny_triggers(&key) {
            self.trip(eff_ts, reason);
        }
        self.status_snapshot()
    }

    /// Records secret-scrubbing hit(s) and trips the circuit breaker if cumulative hits
    /// within the sliding window reach `max_secret_scrub_hits_in_window`.
    pub fn record_secret_scrub_hit(&mut self, now_unix_s: u64, hits: usize) -> BehavioralStatus {
        let eff_ts = self.update_clock_and_prune(now_unix_s);
        if hits == 0 {
            return self.status_snapshot();
        }

        self.push_scrub_event(ScrubEvent {
            timestamp_unix_s: eff_ts,
            hits,
        });

        if self.tripped_reason.is_some() || self.config.max_secret_scrub_hits_in_window == 0 {
            return self.status_snapshot();
        }

        let total_hits = self
            .scrub_events
            .iter()
            .fold(0usize, |acc, ev| acc.saturating_add(ev.hits));
        if total_hits >= self.config.max_secret_scrub_hits_in_window {
            self.trip(
                eff_ts,
                AnomalyTripReason::SecretLeakBurst {
                    hits: total_hits,
                    limit: self.config.max_secret_scrub_hits_in_window,
                },
            );
        }
        self.status_snapshot()
    }

    /// Explicitly resets the circuit breaker state, clearing all buffered events and cooldowns.
    pub fn reset(&mut self) {
        self.deny_events.clear();
        self.scrub_events.clear();
        self.tripped_reason = None;
        self.cooldown_until_unix_s = None;
        self.high_water_unix_s = 0;
    }

    fn update_clock_and_prune(&mut self, now_unix_s: u64) -> u64 {
        if now_unix_s > self.high_water_unix_s {
            self.high_water_unix_s = now_unix_s;
        }
        let eff_ts = now_unix_s.max(self.high_water_unix_s);
        if self
            .cooldown_until_unix_s
            .is_some_and(|until| now_unix_s >= until)
        {
            self.tripped_reason = None;
            self.cooldown_until_unix_s = None;
        }
        let window = self.config.window_secs;
        if window == 0 {
            self.deny_events.retain(|e| e.timestamp_unix_s >= eff_ts);
            self.scrub_events.retain(|e| e.timestamp_unix_s >= eff_ts);
        } else {
            self.deny_events
                .retain(|e| eff_ts.saturating_sub(e.timestamp_unix_s) < window);
            self.scrub_events
                .retain(|e| eff_ts.saturating_sub(e.timestamp_unix_s) < window);
        }
        eff_ts
    }

    fn push_deny_event(&mut self, event: DenyEvent) {
        while self.deny_events.len() >= MAX_EVENTS {
            self.deny_events.pop_front();
        }
        self.deny_events.push_back(event);
    }

    fn push_scrub_event(&mut self, event: ScrubEvent) {
        while self.scrub_events.len() >= MAX_EVENTS {
            self.scrub_events.pop_front();
        }
        self.scrub_events.push_back(event);
    }

    fn evaluate_deny_triggers(&self, action_key: &str) -> Option<AnomalyTripReason> {
        let total_denies = self.deny_events.len();
        let mut identical_denies = 0usize;
        let mut distinct_hosts: HashSet<&str> = HashSet::new();

        for ev in &self.deny_events {
            if ev.action_key == action_key {
                identical_denies = identical_denies.saturating_add(1);
            }
            if let Some(host) = ev.denied_host.as_deref() {
                distinct_hosts.insert(host);
            }
        }

        if self.config.max_identical_denies_in_window > 0 {
            let limit = self.config.max_identical_denies_in_window.min(MAX_EVENTS);
            if identical_denies >= limit {
                return Some(AnomalyTripReason::IdenticalDenyLoop {
                    action_key: action_key.to_string(),
                    count: identical_denies,
                    limit,
                });
            }
        }

        if self.config.max_distinct_denied_hosts_in_window > 0 {
            let limit = self
                .config
                .max_distinct_denied_hosts_in_window
                .min(MAX_EVENTS);
            if distinct_hosts.len() >= limit {
                return Some(AnomalyTripReason::HostSpray {
                    distinct_hosts: distinct_hosts.len(),
                    limit,
                });
            }
        }

        if self.config.max_denies_in_window > 0 {
            let limit = self.config.max_denies_in_window.min(MAX_EVENTS);
            if total_denies >= limit {
                return Some(AnomalyTripReason::DenyBurst {
                    count: total_denies,
                    limit,
                });
            }
        }

        None
    }

    fn trip(&mut self, now_unix_s: u64, reason: AnomalyTripReason) {
        let base_ts = now_unix_s.max(self.high_water_unix_s);
        self.tripped_reason = Some(reason);
        self.cooldown_until_unix_s = Some(base_ts.saturating_add(self.config.cooldown_secs));
    }

    fn status_snapshot(&self) -> BehavioralStatus {
        let recent_denies = self.deny_events.len();
        let recent_scrub_hits = self
            .scrub_events
            .iter()
            .fold(0usize, |acc, ev| acc.saturating_add(ev.hits));
        let tripped = self.tripped_reason.is_some();
        BehavioralStatus {
            tripped,
            action: tripped.then_some(self.config.trip_action),
            reason: self.tripped_reason.clone(),
            cooldown_until_unix_s: self.cooldown_until_unix_s,
            recent_denies,
            recent_scrub_hits,
        }
    }
}
