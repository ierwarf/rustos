use super::*;

fn contract() -> Contract {
    toml::from_str(
        r#"
version = 1
[effects]
copy = ["method:copy_from_slice"]
lock = ["method:GLOBAL.lock", "method:lock"]
[[scope]]
id = "leaf"
domain = "test"
path = "owner.rs"
symbol = "Owner::hot"
unit = "one request"
"#,
    )
    .unwrap()
}

fn inspect(source: &str) -> Counters {
    let contract = contract();
    let tree = syn::parse_file(source).unwrap();
    let selectors = contract.selectors().unwrap();
    let mut counters = Counters::new();
    for site in syntax::inventory(&tree, "Owner::hot").unwrap() {
        counters
            .entry(classify(&site, &selectors))
            .or_default()
            .record(&site)
            .unwrap();
    }
    counters
}

#[test]
fn comments_strings_and_other_functions_do_not_charge_an_operation() {
    let costs = inspect(
        r#"
        impl Owner {
            fn hot(&self) {
                // self.buf.copy_from_slice(src);
                let _ = "GLOBAL.lock()";
                fn cold() { GLOBAL.lock(); }
                self.buf.copy_from_slice(src);
            }
            fn cold(&self) { GLOBAL.lock(); }
        }
    "#,
    );
    assert_eq!(
        costs,
        BTreeMap::from([("effect:copy".into(), Cost([1, 0, 1, 0]))])
    );
}

#[test]
fn repetition_counts_literal_ranges_and_exposes_unknown_callbacks() {
    let costs = inspect(
        r#"
        impl Owner {
            fn hot(&self) {
                GLOBAL.lock();
                for _ in 1..=4 {
                    for _ in 2..5 {
                        GLOBAL.lock();
                    }
                }
                batch.iter().for_each(|x| GLOBAL.lock());
                while needs_retry() { GLOBAL.lock(); }
            }
        }
    "#,
    );
    assert_eq!(costs["effect:lock"], Cost([4, 3, 13, 2]));
    assert_eq!(costs["opaque:fn:needs_retry"], Cost([1, 1, 0, 1]));
}

#[test]
fn a_new_wrapper_or_moving_a_call_under_a_loop_refuses_the_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let contract = contract();
    let source = tmp.path().join("owner.rs");
    fs::write(&source, "impl Owner { fn hot(&self) { GLOBAL.lock(); } }").unwrap();
    let before = analyze(tmp.path(), &contract).unwrap();
    let approved = candidate(&before);
    fs::write(
        &source,
        "impl Owner { fn hot(&self) { for _ in 0..N { GLOBAL.lock(); } work_elsewhere(); } }",
    )
    .unwrap();
    let mut after = analyze(tmp.path(), &contract).unwrap();
    compare(&mut after, &approved);
    assert!(
        after
            .failures
            .iter()
            .any(|failure| failure.contains("effect:lock"))
    );
    assert!(
        after
            .failures
            .iter()
            .any(|failure| failure.contains("opaque:fn:work_elsewhere"))
    );
}

#[test]
fn a_macro_token_change_cannot_hide_behind_the_old_call_count() {
    let before = inspect("impl Owner { fn hot(&self) { log!(state); } }");
    let after = inspect("impl Owner { fn hot(&self) { log!(GLOBAL.lock()); } }");
    assert_eq!(before.len(), 1);
    assert_eq!(after.len(), 1);
    assert_ne!(before.keys().next(), after.keys().next());
    assert!(
        after
            .keys()
            .next()
            .unwrap()
            .starts_with("opaque:macro:log#")
    );
}

#[test]
fn a_missing_or_ambiguous_function_cannot_certify_an_empty_path() {
    let empty = syn::parse_file("impl Owner { fn cold() {} }").unwrap();
    assert!(syntax::inventory(&empty, "Owner::hot").is_err());
    let ambiguous =
        syn::parse_file("impl Owner { fn hot() {} } impl Other for Owner { fn hot() {} }").unwrap();
    assert!(syntax::inventory(&ambiguous, "Owner::hot").is_err());
    assert!(syntax::inventory(&ambiguous, "<Owner as Other>::hot").is_ok());
}

#[test]
fn a_changed_literal_loop_bound_is_detected_even_with_the_same_call_sites() {
    let before = inspect("impl Owner { fn hot() { for _ in 0..4 { GLOBAL.lock(); } } }");
    let after = inspect("impl Owner { fn hot() { for _ in 0..64 { GLOBAL.lock(); } } }");
    assert_eq!(before["effect:lock"], Cost([1, 1, 4, 0]));
    assert_eq!(after["effect:lock"], Cost([1, 1, 64, 0]));
    assert!(after["effect:lock"].exceeds(before["effect:lock"]));
}

#[test]
fn size_arguments_are_ratcheted_and_literal_bytes_have_a_local_bound() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("owner.rs");
    let mut contract = contract();
    contract
        .effects
        .get_mut("copy")
        .unwrap()
        .push("fn:move_bytes".into());
    contract.quantities.insert(
        "fn:move_bytes".into(),
        Quantity {
            arg: 2,
            unit: QuantityUnit::Bytes,
        },
    );
    fs::write(
        &source,
        "impl Owner { fn hot() { for _ in 0..4 { move_bytes(a, b, 64); } } }",
    )
    .unwrap();
    let before = analyze(tmp.path(), &contract).unwrap();
    let site = &before.scopes[0].sites[1];
    assert_eq!(site.quantity.as_ref().unwrap().max_quantity, Some(256));
    fs::write(
        &source,
        "impl Owner { fn hot() { for _ in 0..4 { move_bytes(a, b, len); } } }",
    )
    .unwrap();
    let mut after = analyze(tmp.path(), &contract).unwrap();
    assert_eq!(
        after.scopes[0].sites[1]
            .quantity
            .as_ref()
            .unwrap()
            .max_quantity,
        None
    );
    compare(&mut after, &candidate(&before));
    assert!(
        after
            .failures
            .iter()
            .any(|failure| failure.contains("quantity:bytes:fn:move_bytes"))
    );
}

#[test]
fn existing_evidence_is_never_overwritten() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("evidence.json");
    write_new(&path, &1).unwrap();
    assert!(write_new(&path, &2).is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), "1\n");
}
