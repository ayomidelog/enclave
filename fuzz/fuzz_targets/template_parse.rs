#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = enclave::workspace::TemplateSpec::parse(text);
        let _ = enclave::enclavefile::parse_enclavefile(text);
    }
});
