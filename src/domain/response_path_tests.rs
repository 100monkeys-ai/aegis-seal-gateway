//! What a path into a response may be, and what it selects.

use serde_json::json;

use super::*;

#[test]
fn a_path_selects_its_values() {
    let response = json!({"items": [{"id": 1, "ok": true}, {"id": 2, "ok": false}]});
    for (path, expected) in [
        ("$.items[0].id", vec![json!(1)]),
        ("$.items[*].id", vec![json!(1), json!(2)]),
        ("$..id", vec![json!(1), json!(2)]),
        ("$.items[?(@.id > 1)].ok", vec![json!(false)]),
        ("$.none", vec![]),
    ] {
        let found = select(&response, path).expect(path);
        assert_eq!(found, expected.iter().collect::<Vec<_>>(), "{path}");
    }
    assert!(select(&response, "$.items[").is_err());
}

#[test]
fn a_path_is_held_to_its_length_its_brackets_and_its_descents() {
    let long = |bytes: usize| format!("${}", "a".repeat(bytes - 1));
    assert_eq!(refusal(&long(MAX_PATH_BYTES)), None);
    assert!(refusal(&long(MAX_PATH_BYTES + 1)).is_some());

    let within = |n: usize| "$".to_string() + &"[".repeat(n) + &"]".repeat(n);
    assert_eq!(refusal(&within(MAX_BRACKETS_WITHIN)), None);
    assert!(refusal(&within(MAX_BRACKETS_WITHIN + 1)).is_some());
    assert_eq!(refusal(&"[0]".repeat(50)), None);

    assert_eq!(refusal("$..a"), None);
    assert!(refusal("$..a..b").is_some());
    assert!(select(&json!({}), "$..a..b").is_err());
}

/// A condition asks one thing of each entry, so a path reads a response in
/// time that grows with its length.
#[test]
fn a_condition_compares_one_value_with_a_fixed_one() {
    for path in [
        "$.items[?(@.id==1)].name",
        "$.items[?(@.mail=='a@b.c')]",
        "$.items[?(@['a..b']==\"x && y\")]",
        "$.items[?(@.score>=1.5)]",
        "$.items[?(@.owner.id)]",
        "$.items[?((@.$id > 1))].list[?(@.ok)]",
        "$.items[?(@.id==1)]..name[*]",
    ] {
        assert_eq!(refusal(path), None, "{path}");
    }
    for path in [
        "$.items[?(@.id==@.id)]",
        "$.items[?(@.id==$.id)]",
        "$.items[?(@.a && @.b)]",
        "$.items[?(1==1||2==2)]",
        "$.items[?(@.a[?(@.b)]==1)]",
        "$.items[?(@..a==1)]",
        "$.items[?(@.*==1)]",
        "$.items[?(@.owner.id==1)]",
        "$.items[?(1 == @['owner']['id'])]",
        // A quote within a name opens no quoted text.
        "$.items.$'[?(@.a==@.b)]'",
        "$.items.it's[?(@.a==@.b)].it's",
        "$.items['a\\'b']",
        "$.items[?(@.a==\u{a0}1)]",
    ] {
        assert!(refusal(path).is_some(), "{path}");
    }
}

/// Each list of a path gives its picks for every value before it, so all lists
/// together pick a bounded number.
#[test]
fn the_lists_of_a_path_pick_only_so_many_values_together() {
    let names = |n: usize| format!("$[{}]", vec!["'a,b'"; n].join(","));
    assert_eq!(refusal(&names(MAX_PICKS)), None);
    assert!(refusal(&names(MAX_PICKS + 1)).is_some());

    let pairs = |n: usize| "$".to_string() + &"[0,1]".repeat(n);
    assert_eq!(refusal(&pairs(4)), None);
    assert!(refusal(&pairs(5)).is_some());
    assert_eq!(refusal("$[0:100][*][0].a[?(@['a','b'])]"), None);
}

/// The longest paths that are taken are read with half the stack a server's
/// thread has.
#[test]
fn a_path_at_the_limit_is_read_on_half_a_stack() {
    let condition = "@.a==1";
    let names = (MAX_PATH_BYTES - "$[?(@)]".len()) / 2;
    let round = MAX_BRACKETS_WITHIN - 2;
    let paths = [
        "$".to_string() + &".a".repeat((MAX_PATH_BYTES - 1) / 2),
        "$".to_string() + &"[0]".repeat((MAX_PATH_BYTES - 1) / 3),
        format!("$[?(@{})]", ".a".repeat(names)),
        format!(
            "$[?({}{condition}{})]",
            "(".repeat(round),
            ")".repeat(round)
        ),
    ];
    for path in paths {
        assert_eq!(refusal(&path), None, "{path}");
        std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(move || select(&json!([{"a": 1}]), &path).map(|found| found.len()))
            .expect("the thread starts")
            .join()
            .expect("the path is read")
            .expect("the path is taken");
    }
}
