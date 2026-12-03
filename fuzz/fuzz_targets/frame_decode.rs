#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut cursor = std::io::Cursor::new(data);
    while let Ok(Some(frame)) =
        enclave_protocol::frame::Frame::decode(&mut cursor).map_err(|_| ())
    {
        let _ = frame.payload.len();
    }
});
