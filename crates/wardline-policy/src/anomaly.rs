#![forbid(unsafe_code)]

//! Sliding-window behavioral anomaly circuit breaker for agent execution sessions.
//!
//! Tracks recent policy denials and secret-scrubbing hits inside a bounded ring buffer
//! (`MAX_EVENTS = 1024`) to prevent memory exhaustion while detecting four anomaly classes:
//! - Total deny bursts (`DenyBurst`)
//! - Runaway identical retry loops (`IdenticalDenyLoop`)
//! - SSRF / exfiltration host spraying (`HostSpray`)
//! - Repeated secret exfiltration attempts (`SecretLeakBurst`)
//!
//! Clock skew safety: sliding-window age checks use `saturating_sub`, cooldown deadlines
//! use `saturating_add` anchored to a monotonic high-water timestamp, and active cooldowns
//! are never shortened or bypassed on backward clock jumps.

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
enum EventKind {
    Deny {
        action_key: String,
        denied_host: Option<String>,
    },
    SecretScrub {
        hits: usize,
    },
}

#[derive(Debug, Clone)]
struct BehavioralEvent {
    timestamp_unix_s: u64,
    kind: EventKind,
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
    events: VecDeque<BehavioralEvent>,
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
            events: VecDeque::new(),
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
        self.update_clock_and_prune(now_unix_s);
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
        self.update_clock_and_prune(now_unix_s);
        let key = normalize_action_key(action_key);
        let norm_host = denied_host.and_then(normalize_denied_host);

        self.push_event(BehavioralEvent {
            timestamp_unix_s: now_unix_s,
            kind: EventKind::Deny {
                action_key: key.clone(),
                denied_host: norm_host,
            },
        });

        if self.tripped_reason.is_some() {
            return self.status_snapshot();
        }
        if let Some(reason) = self.evaluate_deny_triggers(&key) {
            self.trip(now_unix_s, reason);
        }
        self.status_snapshot()
    }

    /// Records secret-scrubbing hit(s) and trips the circuit breaker if cumulative hits
    /// within the sliding window reach `max_secret_scrub_hits_in_window`.
    pub fn record_secret_scrub_hit(&mut self, now_unix_s: u64, hits: usize) -> BehavioralStatus {
        self.update_clock_and_prune(now_unix_s);
        if hits == 0 {
            return self.status_snapshot();
        }

        self.push_event(BehavioralEvent {
            timestamp_unix_s: now_unix_s,
            kind: EventKind::SecretScrub { hits },
        });

        if self.tripped_reason.is_some() || self.config.max_secret_scrub_hits_in_window == 0 {
            return self.status_snapshot();
        }

        let total_hits = self.events.iter().fold(0usize, |acc, ev| match &ev.kind {
            EventKind::SecretScrub { hits: h } => acc.saturating_add(*h),
            EventKind::Deny { .. } => acc,
        });
        if total_hits >= self.config.max_secret_scrub_hits_in_window {
            self.trip(
                now_unix_s,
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
        self.events.clear();
        self.tripped_reason = None;
        self.cooldown_until_unix_s = None;
        self.high_water_unix_s = 0;
    }

    fn update_clock_and_prune(&mut self, now_unix_s: u64) {
        if now_unix_s > self.high_water_unix_s {
            self.high_water_unix_s = now_unix_s;
        }
        if self
            .cooldown_until_unix_s
            .is_some_and(|until| now_unix_s >= until)
        {
            self.tripped_reason = None;
            self.cooldown_until_unix_s = None;
        }
        let window = self.config.window_secs;
        if window == 0 {
            self.events.retain(|e| e.timestamp_unix_s >= now_unix_s);
        } else {
            self.events
                .retain(|e| now_unix_s.saturating_sub(e.timestamp_unix_s) < window);
        }
    }

    fn push_event(&mut self, event: BehavioralEvent) {
        while self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    fn evaluate_deny_triggers(&self, action_key: &str) -> Option<AnomalyTripReason> {
        let mut total_denies = 0usize;
        let mut identical_denies = 0usize;
        let mut distinct_hosts: HashSet<&str> = HashSet::new();

        for ev in &self.events {
            if let EventKind::Deny {
                action_key: ev_key,
                denied_host: ev_host,
            } = &ev.kind
            {
                total_denies = total_denies.saturating_add(1);
                if ev_key == action_key {
                    identical_denies = identical_denies.saturating_add(1);
                }
                if let Some(host) = ev_host.as_deref() {
                    distinct_hosts.insert(host);
                }
            }
        }

        if self.config.max_identical_denies_in_window > 0
            && identical_denies >= self.config.max_identical_denies_in_window
        {
            return Some(AnomalyTripReason::IdenticalDenyLoop {
                action_key: action_key.to_string(),
                count: identical_denies,
                limit: self.config.max_identical_denies_in_window,
            });
        }

        if self.config.max_distinct_denied_hosts_in_window > 0
            && distinct_hosts.len() >= self.config.max_distinct_denied_hosts_in_window
        {
            return Some(AnomalyTripReason::HostSpray {
                distinct_hosts: distinct_hosts.len(),
                limit: self.config.max_distinct_denied_hosts_in_window,
            });
        }

        if self.config.max_denies_in_window > 0 && total_denies >= self.config.max_denies_in_window
        {
            return Some(AnomalyTripReason::DenyBurst {
                count: total_denies,
                limit: self.config.max_denies_in_window,
            });
        }

        None
    }

    fn trip(&mut self, now_unix_s: u64, reason: AnomalyTripReason) {
        let base_ts = now_unix_s.max(self.high_water_unix_s);
        self.tripped_reason = Some(reason);
        self.cooldown_until_unix_s = Some(base_ts.saturating_add(self.config.cooldown_secs));
    }

    fn status_snapshot(&self) -> BehavioralStatus {
        let mut recent_denies = 0usize;
        let mut recent_scrub_hits = 0usize;
        for ev in &self.events {
            match &ev.kind {
                EventKind::Deny { .. } => {
                    recent_denies = recent_denies.saturating_add(1);
                }
                EventKind::SecretScrub { hits } => {
                    recent_scrub_hits = recent_scrub_hits.saturating_add(*hits);
                }
            }
        }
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
