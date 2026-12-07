//! Layered decision engine.
//!
//! Evaluation order: hardcoded protections, then deny rules in any
//! layer, then ceilings, then allow rules, then the highest-authority
//! default. Conditions a tier cannot see are `Unknown`: unknown never
//! matches a deny and never un-matches an allow, so later tiers with more
//! context can only narrow. [`decide`] also derives the explanation path,
//! so `explain` and enforcement share this one implementation.

mod ctx;
mod eval;

pub use ctx::{
    request_ctx, CtxError, Decision, EmptyLists, ListMatcher, Match3, NormalizedView, PathStep,
    Reason, RequestCtx, Terminal, Tier, Verdict,
};
pub use eval::{collapse_with_answers, decide, is_protected_range, matches_deny, name_admitted};
