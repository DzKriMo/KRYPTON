//! Scope rules and the engine that evaluates targets against them.
//!
//! Every component that sends traffic on the user's behalf (Repeater, the
//! crawler, the scanner, MCP tools) must ask this crate before acting.
//!
//! Evaluation rules:
//!
//! * A target is in scope only if at least one include rule matches it
//!   and no exclude rule matches it. With no rules, nothing is in scope.
//! * Exclude rules always win, whatever order the rules were added in.
//! * When a path can be read more than one way (percent-encoded slashes,
//!   backslashes, letter case), an include rule must match every reading
//!   and an exclude rule matches if any reading matches. Ambiguity always
//!   resolves toward "out of scope".
//! * A redirect is evaluated as a new target. Being redirected from an
//!   in-scope URL grants nothing.

mod policy;
mod rule;
mod target;

pub use policy::{Decision, ScopePolicy, Verdict};
pub use rule::{HostMatcher, PathPrefix, RuleAction, RuleError, Scheme, ScopeRule};
pub use target::{Target, TargetError, TargetHost};
