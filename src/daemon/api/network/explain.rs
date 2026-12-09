use super::*;

/// `POST /v1/network/validate`: run the apply pipeline through
/// compilation and report the verdict; always succeeds at the HTTP
/// layer. A present-but-broken policy is a report (`valid: false`),
/// not a request error — only a missing or non-object `policy`
/// field is `INVALID_ARGUMENT`.
///
/// The pipeline mirrors apply exactly (system merge, profile
/// expansion, list pinning, compile, list validation), so validate
/// cannot approve what apply would reject. Nothing is written.
pub(crate) fn validate(state_dir: &std::path::Path, body: &Value) -> Result<Value, ApiError> {
    let doc = policy_doc(body)?;
    let bundle = match serde_json::from_value::<RawPolicyBundle>(doc.clone()) {
        Err(error) => {
            return Ok(crate::network::policy_doc::invalid_report(
                crate::network::policy_doc::doc_digest(doc),
                "policy_parse",
                format!("policy document does not parse: {error}"),
            ));
        }
        Ok(bundle) => bundle,
    };
    // Global candidates validate against the caller's project; no
    // workspace means no template to pin.
    Ok(crate::network::policy_doc::validate_bundle(
        &bundle,
        state_dir,
        &crate::project::current(),
        None,
    ))
}

/// `POST /v1/network/explain`: evaluate a hypothetical request against an
/// inline policy. Unlike `validate`, an unusable policy is a request error
/// (`NETWORK_POLICY_INVALID`) because there is no decision to report.
pub(crate) fn explain(body: &Value) -> Result<Value, ApiError> {
    let doc = policy_doc(body)?;
    let bundle: RawPolicyBundle = serde_json::from_value(doc.clone()).map_err(|error| {
        ApiError::new(
            ErrorCode::NetworkPolicyInvalid,
            format!("policy document does not parse: {error}"),
        )
    })?;
    let compiled = compile(bundle, AdminFlags::default()).map_err(|error| {
        let api = ApiError::new(ErrorCode::NetworkPolicyInvalid, error.to_string());
        match &error {
            CompileError::CeilingExceeded {
                layer,
                rule,
                ceiling,
            } => api.with_details(json!({
                "exceeds_ceiling": {
                    "layer": layer,
                    "rule": rule,
                    "ceiling": ceiling,
                },
            })),
            CompileError::Policy(_) => api,
        }
    })?;
    let target = body.get("target").and_then(Value::as_str).ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidArgument,
            "explain requires a string 'target' (URL, domain, or IP literal)",
        )
    })?;
    let port = body
        .get("port")
        .map(|port| {
            port.as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "explain 'port' must be an integer 0-65535",
                    )
                })
        })
        .transpose()?;
    let ip = body
        .get("ip")
        .map(|ip| {
            ip.as_str()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidArgument,
                        "explain 'ip' must be an IP literal",
                    )
                })
        })
        .transpose()?;
    let ctx = request_ctx(
        target,
        body.get("method").and_then(Value::as_str),
        port,
        ip,
        body.get("tier").and_then(Value::as_str),
    )
    .map_err(|error| ApiError::new(ErrorCode::InvalidArgument, error.to_string()))?;
    let decision = decide(&compiled.policy, &ctx, &EmptyLists);
    Ok(json!({
        "decision": decision,
        "policy_digest": compiled.report.digest,
    }))
}

/// The policy document travels as `body.policy`; a bare bundle (no wrapper)
/// is accepted too, mirroring the workspace network setter.
fn policy_doc(body: &Value) -> Result<&Value, ApiError> {
    let doc = body.get("policy").unwrap_or(body);
    if doc.is_object() {
        Ok(doc)
    } else {
        Err(ApiError::new(
            ErrorCode::InvalidArgument,
            "request must carry a 'policy' object (or be the policy document itself)",
        ))
    }
}
