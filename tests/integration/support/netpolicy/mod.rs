//! Live policy-application fixtures: fake origins, bundle builders,
//! and the per-phase daemon fixture.

mod fixture;
mod helpers;
mod origins;

pub(crate) use fixture::{
    base_tls, live_ruleset, pipe_hold, pipe_to, sni_bundle, t3_records, Fixture,
};
pub(crate) use helpers::{
    allow_bundle, chain_counters, chain_deny_counters, client_hello_bytes, deny_all_bundle,
    deny_all_bundle_with_ingress, exec_in, extract_address, netd_binary, nft_json, raw_allow_rule,
    raw_deny_rule, set_policy, workspace_dir_in_state, workspace_record, FAKE_NAME, FAKE_UPSTREAM,
    PUB_ADDR, PUB_NAME,
};
pub(crate) use origins::{
    EchoServer, FeedOrigin, IdleStub, MiniOrigin, MiniRedirect, TlsOrigin, FEED_EMPTY_SIG,
    FEED_KEY_B64, FEED_SIG_V1, FEED_SIG_V2, FEED_V1, FEED_V2, ORIGIN_IP,
};
