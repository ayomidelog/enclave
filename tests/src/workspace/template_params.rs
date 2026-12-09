use super::*;
use std::collections::BTreeMap;

fn declarations() -> BTreeMap<String, ParamSpec> {
    BTreeMap::from([
        (
            "name".to_string(),
            ParamSpec {
                param_type: ParamType::String,
                default: None,
                description: None,
            },
        ),
        (
            "port".to_string(),
            ParamSpec {
                param_type: ParamType::Integer,
                default: Some(toml::Value::Integer(3000)),
                description: None,
            },
        ),
        (
            "debug".to_string(),
            ParamSpec {
                param_type: ParamType::Boolean,
                default: None,
                description: None,
            },
        ),
    ])
}

#[test]
fn placeholders_are_found_in_order() {
    assert_eq!(
        placeholders("a {{var.one}} b {{ var.two }} c"),
        vec!["one".to_string(), "two".to_string()]
    );
    assert!(placeholders("no placeholders").is_empty());
    assert!(placeholders("{{ something }}").is_empty());
    assert!(placeholders("unterminated {{ var.x").is_empty());
}

#[test]
fn values_resolve_with_defaults_and_type_checks() {
    let resolved = resolve_values(
        &declarations(),
        &BTreeMap::from([
            ("name".to_string(), serde_json::json!("app")),
            ("debug".to_string(), serde_json::json!(true)),
        ]),
    )
    .expect("resolve");
    assert_eq!(resolved["name"], "app");
    assert_eq!(resolved["port"], "3000");
    assert_eq!(resolved["debug"], "true");

    let error = resolve_values(&declarations(), &BTreeMap::new()).expect_err("missing required");
    assert!(format!("{error:#}").contains("'debug'"), "{error:#}");

    let error = resolve_values(
        &declarations(),
        &BTreeMap::from([("bogus".to_string(), serde_json::json!(1))]),
    )
    .expect_err("unknown");
    assert!(format!("{error:#}").contains("no param"), "{error:#}");

    let error = resolve_values(
        &declarations(),
        &BTreeMap::from([
            ("name".to_string(), serde_json::json!("app")),
            ("port".to_string(), serde_json::json!("not-a-number")),
            ("debug".to_string(), serde_json::json!(false)),
        ]),
    )
    .expect_err("mistyped");
    assert!(format!("{error:#}").contains("wrong type"), "{error:#}");
}

#[test]
fn render_substitutes_and_rejects_unknown_names() {
    let resolved = BTreeMap::from([("name".to_string(), "app".to_string())]);
    assert_eq!(
        render_text("hi {{ var.name }}!", &resolved).expect("render"),
        "hi app!"
    );
    assert_eq!(
        render_text("untouched {{ other }} text", &resolved).expect("render"),
        "untouched {{ other }} text"
    );
    let error = render_text("{{ var.missing }}", &resolved).expect_err("unknown");
    assert!(format!("{error:#}").contains("no value"), "{error:#}");
}

#[test]
fn param_names_and_defaults_are_validated() {
    ParamSpec {
        param_type: ParamType::Integer,
        default: Some(toml::Value::Integer(3)),
        description: None,
    }
    .validate("good_name")
    .expect("valid");
    ParamSpec {
        param_type: ParamType::String,
        default: None,
        description: None,
    }
    .validate("9bad")
    .expect_err("bad name");
    ParamSpec {
        param_type: ParamType::Boolean,
        default: Some(toml::Value::String("yes".to_string())),
        description: None,
    }
    .validate("flag")
    .expect_err("mistyped default");
}
