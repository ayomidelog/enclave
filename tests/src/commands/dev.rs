use super::*;

use std::time::Duration;

fn unique_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("enclave-dev-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn debouncer_never_fires_without_a_change() {
    let debouncer = ChangeDebouncer::new(Duration::from_millis(300));
    let now = Instant::now();
    assert!(!debouncer.due(now));
    assert!(!debouncer.due(now + Duration::from_secs(60)));
}

#[test]
fn debouncer_fires_once_the_delay_elapses() {
    let mut debouncer = ChangeDebouncer::new(Duration::from_millis(300));
    let changed_at = Instant::now();
    debouncer.note(true, changed_at);
    assert!(!debouncer.due(changed_at));
    assert!(!debouncer.due(changed_at + Duration::from_millis(299)));
    assert!(debouncer.due(changed_at + Duration::from_millis(300)));
}

#[test]
fn debouncer_waits_out_continued_changes() {
    let mut debouncer = ChangeDebouncer::new(Duration::from_millis(300));
    let first = Instant::now();
    debouncer.note(true, first);
    let second = first + Duration::from_millis(200);
    debouncer.note(true, second);
    assert!(!debouncer.due(first + Duration::from_millis(300)));
    assert!(debouncer.due(second + Duration::from_millis(300)));
}

#[test]
fn debouncer_reset_clears_a_pending_change() {
    let mut debouncer = ChangeDebouncer::new(Duration::from_millis(300));
    let changed_at = Instant::now();
    debouncer.note(true, changed_at);
    debouncer.reset();
    assert!(!debouncer.due(changed_at + Duration::from_secs(60)));
}

#[test]
fn snapshot_is_stable_without_changes() {
    let dir = unique_dir("stable");
    let file = dir.join("Enclavefile");
    std::fs::write(&file, "[sandbox]\nname = \"devbox\"\n").expect("write file");
    let before = snapshot_watch_paths(&[file.clone()]);
    let after = snapshot_watch_paths(&[file]);
    assert_eq!(before, after);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_detects_a_content_change() {
    let dir = unique_dir("content");
    let file = dir.join("Enclavefile");
    std::fs::write(&file, "[sandbox]\nname = \"devbox\"\n").expect("write file");
    let before = snapshot_watch_paths(&[file.clone()]);
    std::fs::write(&file, "[sandbox]\nname = \"devbox\"\n# touched\n").expect("rewrite file");
    let after = snapshot_watch_paths(&[file]);
    assert_ne!(before, after);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn watch_paths_collects_a_templates_tree() {
    let dir = unique_dir("templates");
    let enclavefile = dir.join("Enclavefile");
    std::fs::write(&enclavefile, "[sandbox]\nname = \"devbox\"\n").expect("write file");
    let nested = dir.join("templates").join("nested");
    std::fs::create_dir_all(&nested).expect("create nested dir");
    std::fs::write(dir.join("templates").join("base.toml"), "x").expect("write template");
    std::fs::write(nested.join("extra.toml"), "y").expect("write nested template");
    let before = snapshot_now(&enclavefile, Some(dir.join("templates").as_path()));
    assert_eq!(before.len(), 3);
    std::fs::write(nested.join("added.toml"), "z").expect("write added template");
    let after = snapshot_now(&enclavefile, Some(dir.join("templates").as_path()));
    assert_ne!(before, after);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prefixed_lines_carry_sandbox_and_workspace() {
    let lines = vec!["hello".to_string(), "world".to_string()];
    assert_eq!(
        prefixed_lines("demo", "app", &lines),
        vec![
            "[demo/app] hello".to_string(),
            "[demo/app] world".to_string(),
        ]
    );
    assert!(prefixed_lines("demo", "app", &[]).is_empty());
}
