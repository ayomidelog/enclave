use super::*;

fn secrets(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

#[test]
fn every_occurrence_of_a_secret_is_replaced() {
    let output = scrub_secrets("token=abc123 and again abc123", &secrets(&["abc123"]));
    assert_eq!(output, "token=[REDACTED] and again [REDACTED]");
}

#[test]
fn the_longest_secret_wins() {
    // Replacing the shorter one first would leave "def" behind.
    let output = scrub_secrets("value abcdef here", &secrets(&["abc", "abcdef"]));
    assert_eq!(output, "value [REDACTED] here");
}

#[test]
fn several_secrets_are_all_replaced() {
    let output = scrub_secrets("one=aaa two=bbb", &secrets(&["aaa", "bbb"]));
    assert_eq!(output, "one=[REDACTED] two=[REDACTED]");
}

#[test]
fn output_without_a_secret_is_unchanged() {
    let text = "nothing to hide here";
    assert_eq!(scrub_secrets(text, &secrets(&["abc123"])), text);
}

#[test]
fn an_empty_secret_does_not_redact_everything() {
    let text = "plain output";
    assert_eq!(scrub_secrets(text, &secrets(&[""])), text);
}

#[test]
fn text_that_is_not_ascii_survives_a_scrub() {
    let output = scrub_secrets("héllo 🔒 token abc123", &secrets(&["abc123"]));
    assert_eq!(output, "héllo 🔒 token [REDACTED]");
}

#[test]
fn a_secret_at_the_very_start_and_end_is_replaced() {
    let output = scrub_secrets("abc123 middle abc123", &secrets(&["abc123"]));
    assert_eq!(output, "[REDACTED] middle [REDACTED]");
}

#[test]
fn a_streaming_secret_split_across_chunks_is_redacted() {
    let mut scrubber = StreamingScrubber::new(&["ghp_secret_value".to_string()]);
    let mut output = scrubber.push(b"before ghp_sec");
    output.extend(scrubber.push(b"ret_val"));
    output.extend(scrubber.push(b"ue after"));
    output.extend(scrubber.finish());
    assert!(!output
        .windows(16)
        .any(|window| window == b"ghp_secret_value"));
    assert_eq!(
        String::from_utf8(output).expect("utf8"),
        "before [REDACTED] after"
    );
}

#[test]
fn streaming_redaction_waits_for_the_longest_secret_at_end_of_stream() {
    let mut scrubber = StreamingScrubber::new(&["abc".to_string(), "abcdef".to_string()]);
    let mut output = scrubber.push(b"x abc");
    output.extend(scrubber.finish());
    assert_eq!(String::from_utf8(output).expect("utf8"), "x [REDACTED]");

    let mut scrubber = StreamingScrubber::new(&["abc".to_string(), "abcdef".to_string()]);
    let mut output = scrubber.push(b"x abc");
    output.extend(scrubber.push(b"def"));
    output.extend(scrubber.finish());
    assert_eq!(String::from_utf8(output).expect("utf8"), "x [REDACTED]");
}

#[test]
fn streaming_text_without_secrets_is_unchanged() {
    let mut scrubber = StreamingScrubber::new(&[]);
    assert_eq!(scrubber.push(b"plain "), b"plain ");
    assert_eq!(scrubber.finish(), b"");
}

#[test]
fn secrets_added_after_the_stream_opened_are_redacted_and_old_ones_stay_redacted() {
    let mut scrubber = StreamingScrubber::new(&["old-token".to_string()]);
    assert_eq!(
        String::from_utf8(scrubber.push(b"old-token ")).expect("utf8"),
        "[REDACTED] "
    );
    scrubber.add_secrets(&["new-token".to_string()]);
    let mut output = scrubber.push(b"new-token");
    output.extend(scrubber.push(b" old-token"));
    output.extend(scrubber.finish());
    assert_eq!(
        String::from_utf8(output).expect("utf8"),
        "[REDACTED] [REDACTED]"
    );
}
