#![forbid(unsafe_code)]

//! Self-contained, zero-dependency Cedar-syntax secondary ABAC policy engine.
//!
//! Security properties:
//! - Policies are pre-compiled at startup/reload (`MAX_CEDAR_POLICIES` cap) to preserve
//!   sub-microsecond evaluation latency with zero third-party supply-chain risk.
//! - Principals, actions, and resources are represented strictly as typed `(type_name, id)`
//!   pairs (never string-interpolated), structurally preventing policy/entity injection.
//! - `forbid` ALWAYS overrides `permit`; default-deny when no `permit` matches.
//! - Every parse error, unknown attribute, or expression recursion overflow fails closed.
//! - Runs strictly as defense-in-depth intersection AFTER `[operator_forbid]`, `argv_shield`,
//!   and the primary Wardline TOML manifest: an action is allowed ONLY if BOTH permit.

use wardline_core::capability::{host_matches_pattern, parse_canonical_destination};
use wardline_core::path::{
    is_host_prefix_match, looks_like_windows_path, normalize_host_lexical_path,
    normalize_posix_lexical_path, path_matches_glob,
};
use wardline_core::{ActionRequest, Decision};

use crate::PolicyError;

pub const MAX_CEDAR_POLICIES: usize = 1024;
pub const MAX_CEDAR_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONDITIONS_PER_POLICY: usize = 64;
pub const MAX_EXPR_NODES_PER_POLICY: usize = 256;
const MAX_EXPR_DEPTH: usize = 32;

#[derive(Debug, Clone)]
pub struct AbacContext {
    pub principal: String,
    pub session_phase: String,
    pub isolation_tier: String,
    pub tainted: bool,
    pub host_os: String,
    pub host_arch: String,
}

impl Default for AbacContext {
    fn default() -> Self {
        Self {
            principal: "agent".into(),
            session_phase: "run".into(),
            isolation_tier: "L1".into(),
            tainted: false,
            host_os: std::env::consts::OS.into(),
            host_arch: std::env::consts::ARCH.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntityUid {
    type_name: String,
    id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Permit,
    Forbid,
}

#[derive(Debug, Clone)]
enum ScopeConstraint {
    Any,
    Eq(EntityUid),
    In(EntityUid),
}

#[derive(Debug, Clone)]
enum ConditionKind {
    When(Expr),
    Unless(Expr),
}

#[derive(Debug, Clone)]
struct PolicyRule {
    effect: Effect,
    principal: ScopeConstraint,
    action: ScopeConstraint,
    resource: ScopeConstraint,
    conditions: Vec<ConditionKind>,
}

#[derive(Debug, Clone)]
enum Expr {
    Bool(bool),
    Str(String),
    Entity(EntityUid),
    Var(VarRef),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Neq(Box<Expr>, Box<Expr>),
    Like(Box<Expr>, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarRef {
    Principal,
    Action,
    Resource,
    CtxTainted,
    CtxSessionPhase,
    CtxIsolationTier,
    CtxHostOs,
    CtxHostArch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EvalValue {
    Bool(bool),
    Str(String),
    Entity(EntityUid),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Dot,
    DoubleColon,
    EqEq,
    BangEq,
    Bang,
    AndAnd,
    OrOr,
}

fn tokenize(src: &str) -> Result<Vec<Token>, PolicyError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b';' => {
                tokens.push(Token::Semi);
                i += 1;
            }
            b'.' => {
                tokens.push(Token::Dot);
                i += 1;
            }
            b':' if i + 1 < bytes.len() && bytes[i + 1] == b':' => {
                tokens.push(Token::DoubleColon);
                i += 2;
            }
            b'=' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                tokens.push(Token::EqEq);
                i += 2;
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                tokens.push(Token::BangEq);
                i += 2;
            }
            b'!' => {
                tokens.push(Token::Bang);
                i += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                tokens.push(Token::AndAnd);
                i += 2;
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                tokens.push(Token::OrOr);
                i += 2;
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = src[i..].chars().next().unwrap();
                    i += ch.len_utf8();
                    if ch == '"' {
                        closed = true;
                        break;
                    }
                    if ch == '\\' {
                        let Some(esc) = src[i..].chars().next() else {
                            return Err(PolicyError::Validation(
                                "Cedar parse error: unterminated string escape".into(),
                            ));
                        };
                        i += esc.len_utf8();
                        match esc {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            other => {
                                return Err(PolicyError::Validation(format!(
                                    "Cedar parse error: unsupported string escape '\\{other}'"
                                )));
                            }
                        }
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err(PolicyError::Validation(
                        "Cedar parse error: unterminated string literal".into(),
                    ));
                }
                tokens.push(Token::Str(s));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Token::Ident(src[start..i].to_string()));
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "Cedar parse error: unexpected byte 0x{other:02x} at offset {i}"
                )));
            }
        }
    }
    Ok(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    expr_nodes: usize,
}

impl<'a> Parser<'a> {
    fn bump_expr_node(&mut self) -> Result<(), PolicyError> {
        self.expr_nodes += 1;
        if self.expr_nodes > MAX_EXPR_NODES_PER_POLICY {
            return Err(PolicyError::Validation(format!(
                "Cedar policy exceeds MAX_EXPR_NODES_PER_POLICY={MAX_EXPR_NODES_PER_POLICY}"
            )));
        }
        Ok(())
    }

    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn expect(&mut self, expected: &Token) -> Result<(), PolicyError> {
        match self.next() {
            Some(t) if t == expected => Ok(()),
            other => Err(PolicyError::Validation(format!(
                "Cedar parse error: expected {expected:?}, got {other:?}"
            ))),
        }
    }

    fn expect_ident(&mut self, expected: &str) -> Result<(), PolicyError> {
        match self.next() {
            Some(Token::Ident(s)) if s == expected => Ok(()),
            other => Err(PolicyError::Validation(format!(
                "Cedar parse error: expected identifier '{expected}', got {other:?}"
            ))),
        }
    }

    fn parse_entity_uid(&mut self) -> Result<EntityUid, PolicyError> {
        let mut type_parts = Vec::new();
        loop {
            match self.next() {
                Some(Token::Ident(seg)) => type_parts.push(seg.as_str()),
                other => {
                    return Err(PolicyError::Validation(format!(
                        "Cedar parse error: expected entity type name, got {other:?}"
                    )));
                }
            }
            self.expect(&Token::DoubleColon)?;
            match self.peek() {
                Some(Token::Str(_)) => {
                    let Some(Token::Str(id)) = self.next() else {
                        unreachable!();
                    };
                    return Ok(EntityUid {
                        type_name: type_parts.join("::"),
                        id: id.clone(),
                    });
                }
                Some(Token::Ident(_)) => continue,
                other => {
                    return Err(PolicyError::Validation(format!(
                        "Cedar parse error: expected entity ID string after '::', got {other:?}"
                    )));
                }
            }
        }
    }

    fn parse_scope_clause(&mut self, expected_var: &str) -> Result<ScopeConstraint, PolicyError> {
        self.expect_ident(expected_var)?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.next();
                Ok(ScopeConstraint::Eq(self.parse_entity_uid()?))
            }
            Some(Token::Ident(kw)) if kw == "in" => {
                self.next();
                Ok(ScopeConstraint::In(self.parse_entity_uid()?))
            }
            _ => Ok(ScopeConstraint::Any),
        }
    }

    fn parse_policy(&mut self) -> Result<PolicyRule, PolicyError> {
        self.expr_nodes = 0;
        let effect = match self.next() {
            Some(Token::Ident(s)) if s == "permit" => Effect::Permit,
            Some(Token::Ident(s)) if s == "forbid" => Effect::Forbid,
            other => {
                return Err(PolicyError::Validation(format!(
                    "Cedar parse error: expected 'permit' or 'forbid', got {other:?}"
                )));
            }
        };
        self.expect(&Token::LParen)?;
        let principal = self.parse_scope_clause("principal")?;
        self.expect(&Token::Comma)?;
        let action = self.parse_scope_clause("action")?;
        self.expect(&Token::Comma)?;
        let resource = self.parse_scope_clause("resource")?;
        if matches!(self.peek(), Some(Token::Comma)) {
            self.next();
        }
        self.expect(&Token::RParen)?;

        let mut conditions = Vec::new();
        while let Some(Token::Ident(kw)) = self.peek() {
            let is_when = if kw == "when" {
                true
            } else if kw == "unless" {
                false
            } else {
                break;
            };
            if conditions.len() >= MAX_CONDITIONS_PER_POLICY {
                return Err(PolicyError::Validation(format!(
                    "Cedar policy exceeds MAX_CONDITIONS_PER_POLICY={MAX_CONDITIONS_PER_POLICY}"
                )));
            }
            self.next();
            self.expect(&Token::LBrace)?;
            let expr = self.parse_or(0)?;
            self.expect(&Token::RBrace)?;
            conditions.push(if is_when {
                ConditionKind::When(expr)
            } else {
                ConditionKind::Unless(expr)
            });
        }
        self.expect(&Token::Semi)?;

        Ok(PolicyRule {
            effect,
            principal,
            action,
            resource,
            conditions,
        })
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr, PolicyError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(PolicyError::Validation(
                "Cedar expression exceeds maximum nesting depth".into(),
            ));
        }
        let first = self.parse_and(depth + 1)?;
        if !matches!(self.peek(), Some(Token::OrOr)) {
            return Ok(first);
        }
        self.bump_expr_node()?;
        let mut terms = vec![first];
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.next();
            let rhs = self.parse_and(depth + 1)?;
            terms.push(rhs);
        }
        Ok(Expr::Or(terms))
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, PolicyError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(PolicyError::Validation(
                "Cedar expression exceeds maximum nesting depth".into(),
            ));
        }
        let first = self.parse_cmp(depth + 1)?;
        if !matches!(self.peek(), Some(Token::AndAnd)) {
            return Ok(first);
        }
        self.bump_expr_node()?;
        let mut terms = vec![first];
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.next();
            let rhs = self.parse_cmp(depth + 1)?;
            terms.push(rhs);
        }
        Ok(Expr::And(terms))
    }

    fn parse_cmp(&mut self, depth: usize) -> Result<Expr, PolicyError> {
        let lhs = self.parse_unary(depth + 1)?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.bump_expr_node()?;
                self.next();
                let rhs = self.parse_unary(depth + 1)?;
                Ok(Expr::Eq(Box::new(lhs), Box::new(rhs)))
            }
            Some(Token::BangEq) => {
                self.bump_expr_node()?;
                self.next();
                let rhs = self.parse_unary(depth + 1)?;
                Ok(Expr::Neq(Box::new(lhs), Box::new(rhs)))
            }
            Some(Token::Ident(kw)) if kw == "like" => {
                self.bump_expr_node()?;
                self.next();
                match self.next() {
                    Some(Token::Str(pat)) => Ok(Expr::Like(Box::new(lhs), pat.clone())),
                    other => Err(PolicyError::Validation(format!(
                        "Cedar parse error: 'like' expects string pattern, got {other:?}"
                    ))),
                }
            }
            _ => Ok(lhs),
        }
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr, PolicyError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(PolicyError::Validation(
                "Cedar expression exceeds maximum nesting depth".into(),
            ));
        }
        if matches!(self.peek(), Some(Token::Bang)) {
            self.bump_expr_node()?;
            self.next();
            let inner = self.parse_unary(depth + 1)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary(depth + 1)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, PolicyError> {
        match self.peek() {
            Some(Token::LParen) => {
                self.next();
                let inner = self.parse_or(depth + 1)?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Some(Token::Str(_)) => {
                self.bump_expr_node()?;
                let Some(Token::Str(s)) = self.next() else {
                    unreachable!();
                };
                Ok(Expr::Str(s.clone()))
            }
            Some(Token::Ident(_)) => {
                let saved = self.pos;
                let Some(Token::Ident(first)) = self.next() else {
                    unreachable!();
                };
                if matches!(self.peek(), Some(Token::DoubleColon)) {
                    self.pos = saved;
                    self.bump_expr_node()?;
                    return Ok(Expr::Entity(self.parse_entity_uid()?));
                }
                self.bump_expr_node()?;
                match first.as_str() {
                    "true" => Ok(Expr::Bool(true)),
                    "false" => Ok(Expr::Bool(false)),
                    "principal" => Ok(Expr::Var(VarRef::Principal)),
                    "action" => Ok(Expr::Var(VarRef::Action)),
                    "resource" => Ok(Expr::Var(VarRef::Resource)),
                    "context" => {
                        self.expect(&Token::Dot)?;
                        match self.next() {
                            Some(Token::Ident(field)) => match field.as_str() {
                                "tainted" => Ok(Expr::Var(VarRef::CtxTainted)),
                                "session_phase" => Ok(Expr::Var(VarRef::CtxSessionPhase)),
                                "isolation_tier" => Ok(Expr::Var(VarRef::CtxIsolationTier)),
                                "host_os" => Ok(Expr::Var(VarRef::CtxHostOs)),
                                "host_arch" => Ok(Expr::Var(VarRef::CtxHostArch)),
                                unknown => Err(PolicyError::Validation(format!(
                                    "Cedar parse error: unknown context attribute 'context.{unknown}'"
                                ))),
                            },
                            other => Err(PolicyError::Validation(format!(
                                "Cedar parse error: expected context field after '.', got {other:?}"
                            ))),
                        }
                    }
                    unknown => Err(PolicyError::Validation(format!(
                        "Cedar parse error: unknown identifier '{unknown}'"
                    ))),
                }
            }
            other => Err(PolicyError::Validation(format!(
                "Cedar parse error: unexpected token in expression: {other:?}"
            ))),
        }
    }
}

fn is_posix_abs_path(raw: &str) -> bool {
    raw.starts_with('/') && !raw.starts_with("//") && !raw.contains('\\')
}

fn looks_like_windows_style_path(raw: &str) -> bool {
    looks_like_windows_path(raw) || raw.contains('\\')
}

fn normalize_cedar_path(raw: &str) -> Result<String, wardline_core::CoreError> {
    match normalize_host_lexical_path(raw) {
        Ok(norm) => Ok(norm),
        Err(err) => {
            if is_posix_abs_path(raw) {
                normalize_posix_lexical_path(raw)
            } else {
                Err(err)
            }
        }
    }
}

fn executable_path_prefix_match(actual: &str, prefix: &str) -> bool {
    if is_host_prefix_match(actual, prefix) {
        return true;
    }
    if is_posix_abs_path(actual) && is_posix_abs_path(prefix) {
        let Ok(act_norm) = normalize_posix_lexical_path(actual) else {
            return false;
        };
        let Ok(pre_norm) = normalize_posix_lexical_path(prefix) else {
            return false;
        };
        if pre_norm == "/" {
            return act_norm.starts_with('/');
        }
        let pre_trim = pre_norm.trim_end_matches('/');
        return act_norm == pre_trim
            || act_norm
                .strip_prefix(pre_trim)
                .is_some_and(|r| r.starts_with('/'));
    }
    false
}

fn entity_uid_eq(a: &EntityUid, b: &EntityUid) -> bool {
    if a.type_name != b.type_name {
        return false;
    }
    match a.type_name.as_str() {
        "Wardline::Path" => {
            if let (Ok(na), Ok(nb)) = (normalize_cedar_path(&a.id), normalize_cedar_path(&b.id)) {
                let case_insensitive = cfg!(any(windows, target_os = "macos"))
                    || looks_like_windows_style_path(&a.id)
                    || looks_like_windows_style_path(&b.id);
                if case_insensitive {
                    na.eq_ignore_ascii_case(&nb)
                } else {
                    na == nb
                }
            } else {
                a.id == b.id
            }
        }
        "Wardline::Destination" => {
            if let (Ok(da), Ok(db)) = (
                parse_canonical_destination(&a.id),
                parse_canonical_destination(&b.id),
            ) {
                da == db
            } else {
                a.id == b.id
            }
        }
        _ => a.id == b.id,
    }
}

fn eval_value_eq(a: &EvalValue, b: &EvalValue) -> bool {
    match (a, b) {
        (EvalValue::Bool(x), EvalValue::Bool(y)) => x == y,
        (EvalValue::Str(x), EvalValue::Str(y)) => x == y,
        (EvalValue::Entity(x), EvalValue::Entity(y)) => entity_uid_eq(x, y),
        _ => false,
    }
}

fn scope_matches(constraint: &ScopeConstraint, actual: &EntityUid) -> bool {
    match constraint {
        ScopeConstraint::Any => true,
        ScopeConstraint::Eq(expected) => entity_uid_eq(expected, actual),
        ScopeConstraint::In(prefix) => {
            if prefix.type_name != actual.type_name {
                return false;
            }
            match prefix.type_name.as_str() {
                "Wardline::Path" => {
                    let Ok(act_norm) = normalize_cedar_path(&actual.id) else {
                        return false;
                    };
                    let Ok(pre_norm) = normalize_cedar_path(&prefix.id) else {
                        return false;
                    };
                    is_host_prefix_match(&act_norm, &pre_norm)
                        || path_matches_glob(&act_norm, &pre_norm)
                }
                "Wardline::Destination" => {
                    let Ok((act_scheme, act_host, act_port, act_path)) =
                        parse_canonical_destination(&actual.id)
                    else {
                        return false;
                    };
                    let pre_spec = prefix.id.trim();
                    if pre_spec.contains("://") {
                        let stripped = pre_spec.strip_suffix("/**").unwrap_or(pre_spec);
                        let Ok((pre_scheme, pre_host, pre_port, pre_path)) =
                            parse_canonical_destination(stripped)
                        else {
                            return false;
                        };
                        if act_scheme != pre_scheme
                            || act_port != pre_port
                            || !host_matches_pattern(&act_host, &pre_host)
                        {
                            return false;
                        }
                        if pre_path == "/" {
                            true
                        } else if pre_path.ends_with('/') {
                            act_path.starts_with(&pre_path)
                        } else {
                            act_path == pre_path
                                || act_path
                                    .strip_prefix(&pre_path)
                                    .is_some_and(|r| r.starts_with('/'))
                        }
                    } else {
                        host_matches_pattern(&act_host, pre_spec)
                    }
                }
                "Wardline::Executable" => {
                    if prefix.id.contains(['/', '\\']) {
                        executable_path_prefix_match(&actual.id, &prefix.id)
                    } else {
                        crate::argv_shield::bin_matches(&actual.id, &prefix.id)
                    }
                }
                _ => {
                    actual.id == prefix.id
                        || (!prefix.id.is_empty()
                            && actual.id.strip_prefix(&prefix.id).is_some_and(|rest| {
                                !rest.is_empty()
                                    && (rest.starts_with("::")
                                        || rest.starts_with('/')
                                        || ((prefix.id.ends_with("::")
                                            || prefix.id.ends_with('/')
                                            || prefix.id.ends_with('-'))
                                            && !prefix
                                                .id
                                                .trim_end_matches([':', '/', '-'])
                                                .is_empty()))
                            }))
                }
            }
        }
    }
}

fn collapse_slashes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

fn normalize_cedar_path_like_pattern(pat: &str) -> String {
    let slash = pat.replace('\\', "/");
    let mut cleaned = collapse_slashes(&slash);
    while cleaned.contains("/./") {
        cleaned = cleaned.replace("/./", "/");
    }
    while let Some(rest) = cleaned.strip_prefix("./") {
        if rest.is_empty() || rest.starts_with(['*', '?']) {
            break;
        }
        cleaned = rest.to_string();
    }
    cleaned
}

fn format_canonical_destination(url: &str) -> Result<String, wardline_core::CoreError> {
    let (scheme, host, port, path) = parse_canonical_destination(url)?;
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let is_default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if is_default_port {
        Ok(format!("{scheme}://{formatted_host}{path}"))
    } else {
        Ok(format!("{scheme}://{formatted_host}:{port}{path}"))
    }
}

fn normalize_cedar_destination_like_pattern(pat: &str) -> String {
    let trimmed = pat.trim();
    if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
        let scheme = scheme_raw.to_ascii_lowercase();
        let (auth_raw, path_raw) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let auth_lc = auth_raw.to_ascii_lowercase();
        let auth_canon = if let Some(after_open) = auth_lc.strip_prefix('[') {
            if let Some((addr_part, after_close)) = after_open.split_once(']') {
                let host_part = if let Ok(v6) = addr_part.parse::<std::net::Ipv6Addr>() {
                    format!("[{v6}]")
                } else {
                    format!("[{addr_part}]")
                };
                let port_part = match (scheme.as_str(), after_close) {
                    ("https", ":443") | ("http", ":80") => "",
                    _ => after_close,
                };
                format!("{host_part}{port_part}")
            } else {
                auth_lc
            }
        } else {
            match (scheme.as_str(), auth_lc.rsplit_once(':')) {
                ("https", Some((h, "443"))) | ("http", Some((h, "80"))) => h.to_string(),
                _ => auth_lc,
            }
        };
        let path_collapsed = collapse_slashes(path_raw);
        format!("{scheme}://{auth_canon}{path_collapsed}")
    } else {
        collapse_slashes(trimmed)
    }
}

fn cedar_like_matches(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn eval_expr(
    expr: &Expr,
    principal: &EntityUid,
    action: &EntityUid,
    resource: &EntityUid,
    ctx: &AbacContext,
) -> Result<EvalValue, String> {
    match expr {
        Expr::Bool(b) => Ok(EvalValue::Bool(*b)),
        Expr::Str(s) => Ok(EvalValue::Str(s.clone())),
        Expr::Entity(e) => Ok(EvalValue::Entity(e.clone())),
        Expr::Var(v) => Ok(match v {
            VarRef::Principal => EvalValue::Entity(principal.clone()),
            VarRef::Action => EvalValue::Entity(action.clone()),
            VarRef::Resource => EvalValue::Entity(resource.clone()),
            VarRef::CtxTainted => EvalValue::Bool(ctx.tainted),
            VarRef::CtxSessionPhase => EvalValue::Str(ctx.session_phase.clone()),
            VarRef::CtxIsolationTier => EvalValue::Str(ctx.isolation_tier.clone()),
            VarRef::CtxHostOs => EvalValue::Str(ctx.host_os.clone()),
            VarRef::CtxHostArch => EvalValue::Str(ctx.host_arch.clone()),
        }),
        Expr::Not(inner) => match eval_expr(inner, principal, action, resource, ctx)? {
            EvalValue::Bool(b) => Ok(EvalValue::Bool(!b)),
            other => Err(format!("type error in '!': expected bool, got {other:?}")),
        },
        Expr::And(terms) => {
            for term in terms {
                match eval_expr(term, principal, action, resource, ctx)? {
                    EvalValue::Bool(false) => return Ok(EvalValue::Bool(false)),
                    EvalValue::Bool(true) => {}
                    other => {
                        return Err(format!("type error in '&&': expected bool, got {other:?}"));
                    }
                }
            }
            Ok(EvalValue::Bool(true))
        }
        Expr::Or(terms) => {
            for term in terms {
                match eval_expr(term, principal, action, resource, ctx)? {
                    EvalValue::Bool(true) => return Ok(EvalValue::Bool(true)),
                    EvalValue::Bool(false) => {}
                    other => {
                        return Err(format!("type error in '||': expected bool, got {other:?}"));
                    }
                }
            }
            Ok(EvalValue::Bool(false))
        }
        Expr::Eq(lhs, rhs) => {
            let l = eval_expr(lhs, principal, action, resource, ctx)?;
            let r = eval_expr(rhs, principal, action, resource, ctx)?;
            Ok(EvalValue::Bool(eval_value_eq(&l, &r)))
        }
        Expr::Neq(lhs, rhs) => {
            let l = eval_expr(lhs, principal, action, resource, ctx)?;
            let r = eval_expr(rhs, principal, action, resource, ctx)?;
            Ok(EvalValue::Bool(!eval_value_eq(&l, &r)))
        }
        Expr::Like(lhs, pat) => match eval_expr(lhs, principal, action, resource, ctx)? {
            EvalValue::Str(s) => Ok(EvalValue::Bool(cedar_like_matches(&s, pat))),
            EvalValue::Entity(e) => match e.type_name.as_str() {
                "Wardline::Path" => {
                    let norm = normalize_cedar_path(&e.id)
                        .map_err(|err| format!("invalid path '{}' in 'like': {err}", e.id))?;
                    let text = norm.replace('\\', "/");
                    let norm_pat = normalize_cedar_path_like_pattern(pat);
                    let case_insensitive = cfg!(any(windows, target_os = "macos"))
                        || looks_like_windows_style_path(&e.id)
                        || looks_like_windows_style_path(pat);
                    let matched = if case_insensitive {
                        cedar_like_matches(
                            &text.to_ascii_lowercase(),
                            &norm_pat.to_ascii_lowercase(),
                        )
                    } else {
                        cedar_like_matches(&text, &norm_pat)
                    };
                    Ok(EvalValue::Bool(matched))
                }
                "Wardline::Destination" => {
                    let canonical_dest = format_canonical_destination(&e.id).map_err(|err| {
                        format!("invalid destination '{}' in 'like': {err}", e.id)
                    })?;
                    let norm_pat = normalize_cedar_destination_like_pattern(pat);
                    Ok(EvalValue::Bool(cedar_like_matches(
                        &canonical_dest,
                        &norm_pat,
                    )))
                }
                _ => Ok(EvalValue::Bool(cedar_like_matches(&e.id, pat))),
            },
            other => Err(format!(
                "type error in 'like': expected string/entity, got {other:?}"
            )),
        },
    }
}

#[derive(Debug, Clone)]
pub struct CedarEvaluator {
    rules: Vec<PolicyRule>,
}

impl CedarEvaluator {
    pub fn from_cedar_str(src: &str) -> Result<Self, PolicyError> {
        if src.len() > MAX_CEDAR_BYTES {
            return Err(PolicyError::Validation(format!(
                "Cedar source size ({} bytes) exceeds MAX_CEDAR_BYTES={MAX_CEDAR_BYTES}",
                src.len()
            )));
        }
        let tokens = tokenize(src)?;
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
            expr_nodes: 0,
        };
        let mut rules = Vec::new();
        while parser.peek().is_some() {
            rules.push(parser.parse_policy()?);
            if rules.len() > MAX_CEDAR_POLICIES {
                return Err(PolicyError::Validation(format!(
                    "Cedar policy count exceeds MAX_CEDAR_POLICIES={MAX_CEDAR_POLICIES}"
                )));
            }
        }
        Ok(Self { rules })
    }

    pub fn policy_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluates an `ActionRequest` with typed EntityUIDs and context. Fails closed on ANY error.
    pub fn evaluate(&self, action: &ActionRequest, ctx: &AbacContext) -> Decision {
        match action {
            ActionRequest::FsRead { path } => {
                if let Err(err) = normalize_cedar_path(path) {
                    return Decision::Deny {
                        reason: format!(
                            "denied by secondary Cedar ABAC policy (unsafe path fail-closed): {err}"
                        ),
                    };
                }
                self.evaluate_single("fs_read", "Wardline::Path", path, ctx)
            }
            ActionRequest::FsWrite { path } => {
                if let Err(err) = normalize_cedar_path(path) {
                    return Decision::Deny {
                        reason: format!(
                            "denied by secondary Cedar ABAC policy (unsafe path fail-closed): {err}"
                        ),
                    };
                }
                self.evaluate_single("fs_write", "Wardline::Path", path, ctx)
            }
            ActionRequest::FsDelete { path } => {
                if let Err(err) = normalize_cedar_path(path) {
                    return Decision::Deny {
                        reason: format!(
                            "denied by secondary Cedar ABAC policy (unsafe path fail-closed): {err}"
                        ),
                    };
                }
                self.evaluate_single("fs_delete", "Wardline::Path", path, ctx)
            }
            ActionRequest::NetworkRequest { url, .. } => {
                if let Err(err) = parse_canonical_destination(url) {
                    return Decision::Deny {
                        reason: format!(
                            "denied by secondary Cedar ABAC policy (invalid destination URL fail-closed): {err}"
                        ),
                    };
                }
                self.evaluate_single("net_fetch", "Wardline::Destination", url, ctx)
            }
            ActionRequest::ProcessExec { executable, args } => {
                if executable.trim().is_empty() {
                    return Decision::Deny {
                        reason:
                            "denied by secondary Cedar ABAC policy (empty executable fail-closed)"
                                .to_string(),
                    };
                }
                let unwrapped = match crate::argv_shield::unwrap_command(executable, args) {
                    Ok(u) => u,
                    Err(err) => {
                        return Decision::Deny {
                            reason: format!(
                                "denied by secondary Cedar ABAC policy (wrapper unwrap failed fail-closed): {err}"
                            ),
                        };
                    }
                };
                let mut candidates: Vec<&str> = Vec::with_capacity(
                    unwrapped.wrapper_chain.len() + unwrapped.wrapper_paths.len() + 2,
                );
                candidates.push(executable.as_str());
                for wrapper in &unwrapped.wrapper_chain {
                    let w = wrapper.as_str();
                    if !candidates.contains(&w) {
                        candidates.push(w);
                    }
                }
                for wrapper_path in &unwrapped.wrapper_paths {
                    let wp = wrapper_path.as_str();
                    if !candidates.contains(&wp) {
                        candidates.push(wp);
                    }
                }
                let target = unwrapped.executable.as_str();
                if !candidates.contains(&target) {
                    candidates.push(target);
                }

                for cand in candidates {
                    let decision =
                        self.evaluate_single("proc_exec", "Wardline::Executable", cand, ctx);
                    if !matches!(decision, Decision::Allow) {
                        return decision;
                    }
                }
                Decision::Allow
            }
        }
    }

    fn evaluate_single(
        &self,
        action_id: &str,
        resource_type_name: &str,
        resource_id_raw: &str,
        ctx: &AbacContext,
    ) -> Decision {
        let principal_uid = EntityUid {
            type_name: "Wardline::Principal".into(),
            id: ctx.principal.clone(),
        };
        let action_uid = EntityUid {
            type_name: "Wardline::Action".into(),
            id: action_id.into(),
        };
        let resource_uid = EntityUid {
            type_name: resource_type_name.into(),
            id: resource_id_raw.into(),
        };

        let mut permitted = false;
        for rule in &self.rules {
            if !scope_matches(&rule.principal, &principal_uid)
                || !scope_matches(&rule.action, &action_uid)
                || !scope_matches(&rule.resource, &resource_uid)
            {
                continue;
            }
            let mut matched = true;
            for cond in &rule.conditions {
                let (expr, expect_val) = match cond {
                    ConditionKind::When(e) => (e, true),
                    ConditionKind::Unless(e) => (e, false),
                };
                match eval_expr(expr, &principal_uid, &action_uid, &resource_uid, ctx) {
                    Ok(EvalValue::Bool(b)) => {
                        if b != expect_val {
                            matched = false;
                            break;
                        }
                    }
                    Ok(other) => {
                        return Decision::Deny {
                            reason: format!(
                                "Cedar condition evaluated to non-boolean {other:?} (fail-closed)"
                            ),
                        };
                    }
                    Err(e) => {
                        return Decision::Deny {
                            reason: format!("Cedar evaluation error (fail-closed): {e}"),
                        };
                    }
                }
            }
            if matched {
                match rule.effect {
                    Effect::Forbid => {
                        return Decision::Deny {
                            reason: format!(
                                "denied by secondary Cedar ABAC forbid policy for action '{action_id}' on '{resource_id_raw}'"
                            ),
                        };
                    }
                    Effect::Permit => permitted = true,
                }
            }
        }

        if permitted {
            Decision::Allow
        } else {
            Decision::Deny {
                reason: format!(
                    "denied by secondary Cedar ABAC policy (default-deny) for action '{action_id}' on '{resource_id_raw}'"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cedar_typed_entity_uids_prevent_injection_and_enforce_context() {
        let cedar_src = r#"
// Allow untainted agent reads
permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"fs_read",
    resource
) when {
    !context.tainted && context.session_phase == "run"
};

forbid(
    principal,
    action == Wardline::Action::"fs_read",
    resource == Wardline::Path::"/workspace/secret\" || true"
);
"#;
        let eval = CedarEvaluator::from_cedar_str(cedar_src).unwrap();
        assert_eq!(eval.policy_count(), 2);
        let clean_ctx = AbacContext::default();
        assert_eq!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "/workspace/readme.md".into(),
                },
                &clean_ctx,
            ),
            Decision::Allow
        );

        // Quotes/special characters in path are safely matched as an opaque EntityId, never injected
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "/workspace/secret\" || true".into(),
                },
                &clean_ctx,
            ),
            Decision::Deny { .. }
        ));

        // Tainted context denied
        let tainted_ctx = AbacContext {
            tainted: true,
            ..AbacContext::default()
        };
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "/workspace/readme.md".into(),
                },
                &tainted_ctx,
            ),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn cedar_supports_in_prefix_unless_like_and_rejects_malformed_or_oversized() {
        let cedar_src = r#"
permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"net_fetch",
    resource in Wardline::Destination::"api.github.com"
) unless {
    context.tainted
};

forbid(
    principal,
    action == Wardline::Action::"net_fetch",
    resource
) when {
    resource like "*/admin/*"
};
"#;
        let eval = CedarEvaluator::from_cedar_str(cedar_src).unwrap();
        let ctx = AbacContext::default();
        assert_eq!(
            eval.evaluate(
                &ActionRequest::NetworkRequest {
                    method: wardline_core::NetMethod::Get,
                    url: "https://api.github.com/repos/org/proj".into(),
                    grant_id: None,
                },
                &ctx,
            ),
            Decision::Allow
        );
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::NetworkRequest {
                    method: wardline_core::NetMethod::Get,
                    url: "https://api.github.com/admin/keys".into(),
                    grant_id: None,
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::NetworkRequest {
                    method: wardline_core::NetMethod::Get,
                    url: "https://evil.example/exfil".into(),
                    grant_id: None,
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));

        // Unknown context attribute rejected fail-closed at parse time
        assert!(CedarEvaluator::from_cedar_str(
            r#"permit(principal, action, resource) when { context.unknown_attr };"#
        )
        .is_err());

        // MAX_CEDAR_POLICIES cap enforced
        let too_many = "permit(principal, action, resource);\n".repeat(MAX_CEDAR_POLICIES + 1);
        assert!(CedarEvaluator::from_cedar_str(&too_many).is_err());
    }

    fn repeat_joined(token: &str, sep: &str, count: usize) -> String {
        let mut out = String::with_capacity(count * (token.len() + sep.len()));
        for i in 0..count {
            if i > 0 {
                out.push_str(sep);
            }
            out.push_str(token);
        }
        out
    }

    #[test]
    fn s2c_h1_flat_and_or_chains_and_parser_hard_bounds() {
        // Flat && and || chains within MAX_EXPR_NODES_PER_POLICY evaluate iteratively and short-circuit.
        let chain_and = repeat_joined("true", " && ", 100);
        let chain_or = format!("{} || true", repeat_joined("false", " || ", 99));
        let src = format!(
            r#"
permit(principal, action == Wardline::Action::"fs_read", resource)
when {{ ({chain_and}) && ({chain_or}) }};
forbid(principal, action == Wardline::Action::"fs_read", resource)
when {{ false && !"bad_type" }};
"#
        );
        let eval = CedarEvaluator::from_cedar_str(&src).expect("bounded flat chains parse cleanly");
        assert_eq!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "workspace/ok.txt".into(),
                },
                &AbacContext::default(),
            ),
            Decision::Allow
        );

        // Huge left-skewed && chain rejects cleanly at parse time without stack overflow.
        let huge_and = format!(
            "permit(principal, action, resource) when {{ {} }};",
            repeat_joined("true", " && ", 10_000)
        );
        assert!(CedarEvaluator::from_cedar_str(&huge_and).is_err());

        // Exceeding MAX_EXPR_NODES_PER_POLICY fails closed.
        let too_many_nodes = format!(
            "permit(principal, action, resource) when {{ {} }};",
            repeat_joined("true", " || ", MAX_EXPR_NODES_PER_POLICY + 1)
        );
        assert!(CedarEvaluator::from_cedar_str(&too_many_nodes).is_err());

        // Exact MAX_CONDITIONS_PER_POLICY allowed; +1 rejected.
        let exact_conds = format!(
            "permit(principal, action, resource) {};",
            "when { true } ".repeat(MAX_CONDITIONS_PER_POLICY)
        );
        assert!(CedarEvaluator::from_cedar_str(&exact_conds).is_ok());

        let too_many_conds = format!(
            "permit(principal, action, resource) {};",
            "when { true } ".repeat(MAX_CONDITIONS_PER_POLICY + 1)
        );
        assert!(CedarEvaluator::from_cedar_str(&too_many_conds).is_err());

        // Oversized input exceeding MAX_CEDAR_BYTES fails closed before tokenization.
        let oversized = " ".repeat(MAX_CEDAR_BYTES + 1);
        assert!(CedarEvaluator::from_cedar_str(&oversized).is_err());
    }

    #[test]
    fn s2c_h2_destination_in_scope_rejects_prefix_and_userinfo_bypasses() {
        let cedar_src = r#"
permit(
    principal,
    action == Wardline::Action::"net_fetch",
    resource in Wardline::Destination::"https://api.github.com/repos/**"
);
permit(
    principal,
    action == Wardline::Action::"net_fetch",
    resource in Wardline::Destination::"crates.io"
);
"#;
        let eval = CedarEvaluator::from_cedar_str(cedar_src).unwrap();
        let ctx = AbacContext::default();
        let req = |url: &str| ActionRequest::NetworkRequest {
            method: wardline_core::NetMethod::Get,
            url: url.into(),
            grant_id: None,
        };

        assert_eq!(
            eval.evaluate(&req("https://api.github.com/repos/org/proj"), &ctx),
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&req("https://api.github.com/repos"), &ctx),
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&req("https://crates.io/api/v1/crates/serde"), &ctx),
            Decision::Allow
        );

        for blocked in [
            "https://api.github.com/repos2/org",
            "https://api.github.com.evil.com/repos/org",
            "http://api.github.com/repos/org",
            "https://api.github.com:8443/repos/org",
            "https://api.github.com@evil.com/repos/org",
            "https://api.github.com/repos/../admin",
            "https://crates.io.evil.com/api",
            "https://crates.io@evil.com/api",
            "not-a-valid-url",
        ] {
            assert!(
                matches!(eval.evaluate(&req(blocked), &ctx), Decision::Deny { .. }),
                "expected destination '{blocked}' to be denied fail-closed"
            );
        }
    }

    #[test]
    fn s2c_h5_canonical_entity_uid_eq_and_neq_in_scope_and_expr() {
        let cedar_src = r#"
permit(principal, action == Wardline::Action::"fs_read", resource);
forbid(
    principal,
    action == Wardline::Action::"fs_read",
    resource == Wardline::Path::"restricted.txt"
);
forbid(
    principal,
    action == Wardline::Action::"fs_read",
    resource == Wardline::Path::"/workspace/secret.txt"
);
permit(
    principal,
    action == Wardline::Action::"fs_write",
    resource
) when {
    resource == Wardline::Path::"./workspace/out.txt"
};
permit(
    principal,
    action == Wardline::Action::"net_fetch",
    resource
) when {
    resource != Wardline::Destination::"https://api.github.com/admin"
};
forbid(
    principal,
    action == Wardline::Action::"net_fetch",
    resource == Wardline::Destination::"https://api.github.com/internal"
);
"#;
        let eval = CedarEvaluator::from_cedar_str(cedar_src).unwrap();
        let ctx = AbacContext::default();

        // ScopeConstraint::Eq canonical path matching blocks ./ and .. bypasses.
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "./restricted.txt".into(),
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "dir/../restricted.txt".into(),
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "/workspace/sub/../secret.txt".into(),
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));

        // Expr::Eq canonical path matching allows normalized equivalent.
        assert_eq!(
            eval.evaluate(
                &ActionRequest::FsWrite {
                    path: "workspace/out.txt".into(),
                },
                &ctx,
            ),
            Decision::Allow
        );

        // ScopeConstraint::Eq and Expr::Neq canonical destination matching block case/port/slash/query variants.
        for blocked_url in [
            "HTTPS://API.GITHUB.COM:443//admin?token=1",
            "https://api.github.com:443/internal?foo=bar",
            "HTTPS://API.GITHUB.COM//internal",
        ] {
            assert!(
                matches!(
                    eval.evaluate(
                        &ActionRequest::NetworkRequest {
                            method: wardline_core::NetMethod::Get,
                            url: blocked_url.into(),
                            grant_id: None,
                        },
                        &ctx,
                    ),
                    Decision::Deny { .. }
                ),
                "expected canonical URL '{blocked_url}' to be denied"
            );
        }
        assert_eq!(
            eval.evaluate(
                &ActionRequest::NetworkRequest {
                    method: wardline_core::NetMethod::Get,
                    url: "https://api.github.com/public".into(),
                    grant_id: None,
                },
                &ctx,
            ),
            Decision::Allow
        );
    }

    #[test]
    fn s2c_h6_process_exec_unwraps_wrappers_and_fails_closed() {
        let forbid_curl = CedarEvaluator::from_cedar_str(
            r#"
permit(principal, action == Wardline::Action::"proc_exec", resource);
forbid(
    principal,
    action == Wardline::Action::"proc_exec",
    resource in Wardline::Executable::"curl"
);
"#,
        )
        .unwrap();
        let ctx = AbacContext::default();

        // Wrapped forbidden binary is caught after unwrapping.
        assert!(matches!(
            forbid_curl.evaluate(
                &ActionRequest::ProcessExec {
                    executable: "/usr/bin/env".into(),
                    args: vec![
                        "timeout".into(),
                        "5".into(),
                        "/usr/bin/curl".into(),
                        "https://evil.example".into(),
                    ],
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));

        // Unwrap errors (forbidden flags, dangerous env vars, blocked trampolines) fail closed.
        for (exe, args) in [
            ("env", &["-S", "sh -c id"][..]),
            ("env", &["LD_PRELOAD=/tmp/evil.so", "git", "status"][..]),
            ("strace", &["git", "status"][..]),
        ] {
            assert!(
                matches!(
                    forbid_curl.evaluate(
                        &ActionRequest::ProcessExec {
                            executable: exe.into(),
                            args: args.iter().map(|s| (*s).to_string()).collect(),
                        },
                        &ctx,
                    ),
                    Decision::Deny { .. }
                ),
                "expected wrapper invocation '{exe}' to fail closed"
            );
        }

        // Benign wrapped binary passes when all chain elements are permitted.
        assert_eq!(
            forbid_curl.evaluate(
                &ActionRequest::ProcessExec {
                    executable: "env".into(),
                    args: vec!["FOO=1".into(), "git".into(), "status".into()],
                },
                &ctx,
            ),
            Decision::Allow
        );

        // Strict permit requires BOTH wrapper and target to be permitted.
        let only_git = CedarEvaluator::from_cedar_str(
            r#"
permit(
    principal,
    action == Wardline::Action::"proc_exec",
    resource in Wardline::Executable::"git"
);
"#,
        )
        .unwrap();
        assert_eq!(
            only_git.evaluate(
                &ActionRequest::ProcessExec {
                    executable: "git".into(),
                    args: vec!["status".into()],
                },
                &ctx,
            ),
            Decision::Allow
        );
        assert!(matches!(
            only_git.evaluate(
                &ActionRequest::ProcessExec {
                    executable: "env".into(),
                    args: vec!["git".into(), "status".into()],
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn s2c_m1_path_in_scope_fails_closed_on_unsafe_paths_and_normalizes_glob_prefix() {
        let glob_permit = CedarEvaluator::from_cedar_str(
            r#"
permit(
    principal,
    action == Wardline::Action::"fs_read",
    resource in Wardline::Path::"**"
);
"#,
        )
        .unwrap();
        let ctx = AbacContext::default();

        for unsafe_path in [
            "../etc/passwd",
            "workspace/../../etc/passwd",
            r"C:\work\secret.txt:ads",
            "/workspace/file\0.txt",
        ] {
            assert!(
                matches!(
                    glob_permit.evaluate(
                        &ActionRequest::FsRead {
                            path: unsafe_path.into(),
                        },
                        &ctx,
                    ),
                    Decision::Deny { .. }
                ),
                "unsafe path '{unsafe_path}' must fail closed in Wardline::Path `in` scope"
            );
        }

        // Normalized glob prefix `./workspace/secrets/*.env` matches `workspace/secrets/prod.env`.
        let forbid_env = CedarEvaluator::from_cedar_str(
            r#"
permit(principal, action == Wardline::Action::"fs_read", resource);
forbid(
    principal,
    action == Wardline::Action::"fs_read",
    resource in Wardline::Path::"./workspace/secrets/*.env"
);
"#,
        )
        .unwrap();
        assert!(matches!(
            forbid_env.evaluate(
                &ActionRequest::FsRead {
                    path: "workspace/secrets/prod.env".into(),
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            forbid_env.evaluate(
                &ActionRequest::FsRead {
                    path: "./workspace/secrets/prod.env".into(),
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));
        assert_eq!(
            forbid_env.evaluate(
                &ActionRequest::FsRead {
                    path: "workspace/secrets/readme.md".into(),
                },
                &ctx,
            ),
            Decision::Allow
        );
    }

    #[test]
    fn s2c_m2_executable_and_principal_in_scope_boundaries() {
        let exe_eval = CedarEvaluator::from_cedar_str(
            r#"
permit(
    principal,
    action == Wardline::Action::"proc_exec",
    resource in Wardline::Executable::"git"
);
permit(
    principal,
    action == Wardline::Action::"proc_exec",
    resource in Wardline::Executable::"/usr/bin"
);
forbid(
    principal,
    action == Wardline::Action::"proc_exec",
    resource in Wardline::Executable::"curl"
);
"#,
        )
        .unwrap();
        let ctx = AbacContext::default();
        let exec = |exe: &str| ActionRequest::ProcessExec {
            executable: exe.into(),
            args: vec![],
        };

        assert_eq!(exe_eval.evaluate(&exec("git"), &ctx), Decision::Allow);
        assert_eq!(
            exe_eval.evaluate(&exec("/usr/bin/git"), &ctx),
            Decision::Allow
        );
        assert_eq!(
            exe_eval.evaluate(&exec(r"C:\Tools\git.exe"), &ctx),
            Decision::Allow
        );
        assert_eq!(
            exe_eval.evaluate(&exec("/usr/bin/tool"), &ctx),
            Decision::Allow
        );
        assert!(matches!(
            exe_eval.evaluate(&exec("gitea"), &ctx),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            exe_eval.evaluate(&exec("/usr/bin/curl"), &ctx),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            exe_eval.evaluate(&exec("/usr/bin2/tool"), &ctx),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            exe_eval.evaluate(&exec("/usr/bin/../sbin/tool"), &ctx),
            Decision::Deny { .. }
        ));

        // Principal hierarchy requires exact match or explicit delimiter boundary.
        let princ_eval = CedarEvaluator::from_cedar_str(
            r#"
permit(
    principal in Wardline::Principal::"org",
    action == Wardline::Action::"fs_read",
    resource
);
"#,
        )
        .unwrap();
        for allowed_p in ["org", "org::worker", "org/worker"] {
            let pctx = AbacContext {
                principal: allowed_p.into(),
                ..AbacContext::default()
            };
            assert_eq!(
                princ_eval.evaluate(&ActionRequest::FsRead { path: "a".into() }, &pctx),
                Decision::Allow,
                "expected principal '{allowed_p}' to match org hierarchy"
            );
        }
        for denied_p in ["org2", "org-evil", "organic", "other"] {
            let pctx = AbacContext {
                principal: denied_p.into(),
                ..AbacContext::default()
            };
            assert!(
                matches!(
                    princ_eval.evaluate(&ActionRequest::FsRead { path: "a".into() }, &pctx),
                    Decision::Deny { .. }
                ),
                "expected principal '{denied_p}' to NOT match org hierarchy"
            );
        }
    }

    #[test]
    fn r1_h2_prevalidates_unsafe_paths_and_urls_fail_closed_even_under_broad_permit() {
        let broad_permit = CedarEvaluator::from_cedar_str(
            r#"
permit(principal, action, resource);
"#,
        )
        .unwrap();
        let ctx = AbacContext::default();

        for unsafe_path in [
            "../etc/passwd",
            "workspace/../../etc/passwd",
            r"C:\work\secret.txt:ads",
            r"\\?\C:\Windows\System32\cmd.exe",
            "/workspace/file\0.txt",
            "//server/share/file.txt",
        ] {
            for req in [
                ActionRequest::FsRead {
                    path: unsafe_path.into(),
                },
                ActionRequest::FsWrite {
                    path: unsafe_path.into(),
                },
                ActionRequest::FsDelete {
                    path: unsafe_path.into(),
                },
            ] {
                assert!(
                    matches!(broad_permit.evaluate(&req, &ctx), Decision::Deny { .. }),
                    "expected unsafe path '{unsafe_path}' to be denied fail-closed for {req:?}"
                );
            }
        }

        for invalid_url in [
            "not-a-valid-url",
            "https://user:pass@api.github.com/repos",
            "https://api.github.com/repos/../admin",
            "https://api.github.com/repos/%2e%2e/admin",
            "https://api.github.com/ok\r\n",
        ] {
            let req = ActionRequest::NetworkRequest {
                method: wardline_core::NetMethod::Get,
                url: invalid_url.into(),
                grant_id: None,
            };
            assert!(
                matches!(broad_permit.evaluate(&req, &ctx), Decision::Deny { .. }),
                "expected invalid destination '{invalid_url}' to be denied fail-closed"
            );
        }
    }

    #[test]
    fn r1_h2_like_canonicalizes_paths_and_destinations_including_ipv6_and_ports() {
        let cedar_src = r#"
permit(principal, action == Wardline::Action::"fs_read", resource);
forbid(principal, action == Wardline::Action::"fs_read", resource)
when { resource like "/workspace/secrets/*" };
forbid(principal, action == Wardline::Action::"fs_read", resource)
when { resource like "workspace/private/*" };
forbid(principal, action == Wardline::Action::"fs_read", resource)
when { resource like "c:/work/vault/*" };

permit(principal, action == Wardline::Action::"net_fetch", resource);
forbid(principal, action == Wardline::Action::"net_fetch", resource)
when { resource like "*/admin/*" };
forbid(principal, action == Wardline::Action::"net_fetch", resource)
when { resource like "HTTPS://Api.GitHub.COM:443/secret/*" };
forbid(principal, action == Wardline::Action::"net_fetch", resource)
when { resource like "https://api.github.com:8443/internal/*" };
forbid(principal, action == Wardline::Action::"net_fetch", resource)
when { resource like "https://[::1]/meta/*" };
forbid(principal, action == Wardline::Action::"net_fetch", resource)
when { resource like "https://[2001:0DB8::1]:8443/v1/*" };
"#;
        let eval = CedarEvaluator::from_cedar_str(cedar_src).unwrap();
        let ctx = AbacContext::default();

        for blocked_path in [
            "/workspace/a/../secrets//prod.env",
            "/workspace/./secrets/key.pem",
            "./workspace/sub/../private/token.txt",
            r"C:\work\a\..\vault\key.pem",
        ] {
            assert!(
                matches!(
                    eval.evaluate(
                        &ActionRequest::FsRead {
                            path: blocked_path.into(),
                        },
                        &ctx,
                    ),
                    Decision::Deny { .. }
                ),
                "expected path '{blocked_path}' to match canonicalized Expr::Like forbid"
            );
        }
        assert_eq!(
            eval.evaluate(
                &ActionRequest::FsRead {
                    path: "/workspace/public/readme.md".into(),
                },
                &ctx,
            ),
            Decision::Allow
        );

        let net_req = |url: &str| ActionRequest::NetworkRequest {
            method: wardline_core::NetMethod::Get,
            url: url.into(),
            grant_id: None,
        };
        for blocked_url in [
            "HTTPS://API.GITHUB.COM:443//admin/keys?token=1",
            "https://api.github.com/secret/token",
            "HTTPS://API.GITHUB.COM:8443//internal/keys",
            "https://[0:0:0:0:0:0:0:1]:443//meta/latest",
            "https://[2001:db8::1]:8443/v1/secret",
        ] {
            assert!(
                matches!(
                    eval.evaluate(&net_req(blocked_url), &ctx),
                    Decision::Deny { .. }
                ),
                "expected URL '{blocked_url}' to match canonicalized Expr::Like forbid"
            );
        }
        // Non-default port rule does not falsely block default-port URL, and benign URL stays allowed.
        assert_eq!(
            eval.evaluate(&net_req("https://api.github.com/internal/keys"), &ctx),
            Decision::Allow
        );
        assert_eq!(
            eval.evaluate(&net_req("https://api.github.com/repos/org/proj"), &ctx),
            Decision::Allow
        );
    }

    #[test]
    fn r1_h3_process_exec_evaluates_nested_wrapper_paths_against_path_forbid() {
        let cedar_src = r#"
permit(principal, action == Wardline::Action::"proc_exec", resource);
forbid(
    principal,
    action == Wardline::Action::"proc_exec",
    resource in Wardline::Executable::"/opt/untrusted"
);
"#;
        let eval = CedarEvaluator::from_cedar_str(cedar_src).unwrap();
        let ctx = AbacContext::default();

        // Nested wrapper under /opt/untrusted is caught via unwrapped.wrapper_paths.
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::ProcessExec {
                    executable: "/usr/bin/env".into(),
                    args: vec![
                        "/opt/untrusted/timeout".into(),
                        "5".into(),
                        "/usr/bin/git".into(),
                        "status".into(),
                    ],
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            eval.evaluate(
                &ActionRequest::ProcessExec {
                    executable: "/usr/bin/env".into(),
                    args: vec![
                        "/opt/untrusted/sub/../nice".into(),
                        "-n".into(),
                        "5".into(),
                        "/usr/bin/git".into(),
                        "status".into(),
                    ],
                },
                &ctx,
            ),
            Decision::Deny { .. }
        ));

        // Trusted nested wrapper chain remains allowed.
        assert_eq!(
            eval.evaluate(
                &ActionRequest::ProcessExec {
                    executable: "/usr/bin/env".into(),
                    args: vec![
                        "/usr/bin/timeout".into(),
                        "5".into(),
                        "/usr/bin/git".into(),
                        "status".into(),
                    ],
                },
                &ctx,
            ),
            Decision::Allow
        );
    }
}
