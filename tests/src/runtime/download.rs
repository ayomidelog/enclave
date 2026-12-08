
use super::*;

#[test]
fn checksum_lines_must_name_the_archive() {
    assert!(checksum_names_archive(
            "1203cb189f027e1babcff14c1cd0bcd4b9cacea2e5bfb4b5d2b45f1e447be508  enclave-linux-x86_64.tar.gz",
            "enclave-linux-x86_64.tar.gz"
        ));
    assert!(checksum_names_archive(
        "1203cb189f027e1babcff14c1cd0bcd4b9cacea2e5bfb4b5d2b45f1e447be508",
        "enclave-linux-x86_64.tar.gz"
    ));
    assert!(!checksum_names_archive(
            "1203cb189f027e1babcff14c1cd0bcd4b9cacea2e5bfb4b5d2b45f1e447be508  enclave-linux-aarch64.tar.gz",
            "enclave-linux-x86_64.tar.gz"
        ));
    assert!(!checksum_names_archive("", "enclave-linux-x86_64.tar.gz"));
}
