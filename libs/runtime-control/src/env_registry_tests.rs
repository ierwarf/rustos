use super::{load_runtime_default_env, RuntimeEnvScope};

fn load(name: &str, body: &str, scope: RuntimeEnvScope) -> Result<Vec<String>, std::io::Error> {
    let path = std::env::temp_dir().join(format!("runtime-env-{name}-{}.tsv", std::process::id()));
    std::fs::write(&path, body).unwrap();
    let result = load_runtime_default_env(path.to_str().unwrap(), scope);
    std::fs::remove_file(path).unwrap();
    result
}

const TEMPLATED: &str = "scope=init\tkey=PATH\tvalue=/bin\n\
    scope=runtime\tkey=HOME\tvalue={profile_root}/home\n\
    scope=runtime\tkey=XDG_RUNTIME_DIR\tvalue={runtime_dir}\n";

#[test]
fn runtime_scope_returns_templates_unresolved() {
    let env = load("runtime", TEMPLATED, RuntimeEnvScope::Runtime).unwrap();
    assert_eq!(env, ["HOME={profile_root}/home", "XDG_RUNTIME_DIR={runtime_dir}"]);
    assert_eq!(load("init", TEMPLATED, RuntimeEnvScope::Init).unwrap(), ["PATH=/bin"]);
}

#[test]
fn unknown_placeholders_and_stray_braces_are_registry_errors() {
    for value in ["/run/user/{uid}", "{runtime_dir", "a}b", "x/{profile_root}"] {
        let body = format!("scope=runtime\tkey=K\tvalue={value}\n");
        let error = load("bad", &body, RuntimeEnvScope::Runtime).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{value}");
        assert!(error.to_string().contains("line 1"), "{error}");
    }
}

#[test]
fn init_scope_cannot_carry_placeholders() {
    let body = "scope=init\tkey=XDG_RUNTIME_DIR\tvalue={runtime_dir}\n";
    let error = load("init-bad", body, RuntimeEnvScope::Runtime).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("init scope"), "{error}");
}
