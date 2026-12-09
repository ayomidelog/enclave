#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Ok(policy) =
            serde_json::from_value::<enclave::workspace::WorkspaceNetworkPolicy>(value)
        {
            let _ = policy.validate();
            let _ = policy.digest();
        }
    }
});
