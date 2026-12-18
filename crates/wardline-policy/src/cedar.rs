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
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path, path_matches_glob};
use wardline_core::{ActionRequest, Decision};

use crate::PolicyError;

pub const MAX_CEDAR_POLICIES: usize = 1024;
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
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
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
}

impl<'a> Parser<'a> {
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
        let mut lhs = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.next();
            let rhs = self.parse_and(depth + 1)?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, PolicyError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(PolicyError::Validation(
                "Cedar expression exceeds maximum nesting depth".into(),
            ));
        }
        let mut lhs = self.parse_cmp(depth + 1)?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.next();
            let rhs = self.parse_cmp(depth + 1)?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self, depth: usize) -> Result<Expr, PolicyError> {
        let lhs = self.parse_unary(depth + 1)?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.next();
                let rhs = self.parse_unary(depth + 1)?;
                Ok(Expr::Eq(Box::new(lhs), Box::new(rhs)))
            }
            Some(Token::BangEq) => {
                self.next();
                let rhs = self.parse_unary(depth + 1)?;
                Ok(Expr::Neq(Box::new(lhs), Box::new(rhs)))
            }
            Some(Token::Ident(kw)) if kw == "like" => {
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
                    return Ok(Expr::Entity(self.parse_entity_uid()?));
                }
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

fn scope_matches(constraint: &ScopeConstraint, actual: &EntityUid) -> bool {
    match constraint {
        ScopeConstraint::Any => true,
        ScopeConstraint::Eq(expected) => expected == actual,
        ScopeConstraint::In(prefix) => {
            if prefix.type_name != actual.type_name {
                return false;
            }
            match prefix.type_name.as_str() {
                "Wardline::Path" => {
                    let act_norm = normalize_host_lexical_path(&actual.id)
                        .unwrap_or_else(|_| actual.id.clone());
                    let pre_norm = normalize_host_lexical_path(&prefix.id)
                        .unwrap_or_else(|_| prefix.id.clone());
                    is_host_prefix_match(&act_norm, &pre_norm)
                        || path_matches_glob(&act_norm, &prefix.id)
                }
                "Wardline::Destination" => {
                    if let Ok((_, host, _, _)) = parse_canonical_destination(&actual.id) {
                        host_matches_pattern(&host, &prefix.id) || actual.id.starts_with(&prefix.id)
                    } else {
                        actual.id.starts_with(&prefix.id)
                    }
                }
                _ => actual.id == prefix.id || actual.id.starts_with(&prefix.id),
            }
        }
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
        Expr::And(lhs, rhs) => match eval_expr(lhs, principal, action, resource, ctx)? {
            EvalValue::Bool(false) => Ok(EvalValue::Bool(false)),
            EvalValue::Bool(true) => match eval_expr(rhs, principal, action, resource, ctx)? {
                EvalValue::Bool(b) => Ok(EvalValue::Bool(b)),
                other => Err(format!("type error in '&&': expected bool, got {other:?}")),
            },
            other => Err(format!("type error in '&&': expected bool, got {other:?}")),
        },
        Expr::Or(lhs, rhs) => match eval_expr(lhs, principal, action, resource, ctx)? {
            EvalValue::Bool(true) => Ok(EvalValue::Bool(true)),
            EvalValue::Bool(false) => match eval_expr(rhs, principal, action, resource, ctx)? {
                EvalValue::Bool(b) => Ok(EvalValue::Bool(b)),
                other => Err(format!("type error in '||': expected bool, got {other:?}")),
            },
            other => Err(format!("type error in '||': expected bool, got {other:?}")),
        },
        Expr::Eq(lhs, rhs) => {
            let l = eval_expr(lhs, principal, action, resource, ctx)?;
            let r = eval_expr(rhs, principal, action, resource, ctx)?;
            Ok(EvalValue::Bool(l == r))
        }
        Expr::Neq(lhs, rhs) => {
            let l = eval_expr(lhs, principal, action, resource, ctx)?;
            let r = eval_expr(rhs, principal, action, resource, ctx)?;
            Ok(EvalValue::Bool(l != r))
        }
        Expr::Like(lhs, pat) => match eval_expr(lhs, principal, action, resource, ctx)? {
            EvalValue::Str(s) => Ok(EvalValue::Bool(cedar_like_matches(&s, pat))),
            EvalValue::Entity(e) => Ok(EvalValue::Bool(cedar_like_matches(&e.id, pat))),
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
        let tokens = tokenize(src)?;
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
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
        let (action_id, resource_type_name, resource_id_raw) = match action {
            ActionRequest::FsRead { path } => ("fs_read", "Wardline::Path", path.as_str()),
            ActionRequest::FsWrite { path } => ("fs_write", "Wardline::Path", path.as_str()),
            ActionRequest::FsDelete { path } => ("fs_delete", "Wardline::Path", path.as_str()),
            ActionRequest::ProcessExec { executable, .. } => {
                ("proc_exec", "Wardline::Executable", executable.as_str())
            }
            ActionRequest::NetworkRequest { url, .. } => {
                ("net_fetch", "Wardline::Destination", url.as_str())
            }
        };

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
}
