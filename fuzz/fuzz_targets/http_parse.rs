#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cursor = std::io::Cursor::new(data);
    let mut reader = std::io::BufReader::new(&mut cursor);
    while let Ok(Some(request)) = enclave_protocol::http::HttpRequest::parse(
        &mut reader,
        1024 * 1024,
        64 * 1024 * 1024,
    )
    .map_err(|_| ())
    {
        let _ = request.path.len();
    }
});
