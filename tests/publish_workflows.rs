// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 100monkeys.ai
//! The shape of the publishing workflows (zaru ITEM-1937).
//!
//! `.github/workflows/crates-publish.yml` gives the registry token to one
//! step, in that step's environment and never on a command line. That step
//! uploads the crate and compiles nothing (`cargo publish --no-verify`). The
//! packaged crate is built in `verify`, a job that is given no secret. A job
//! that is given the token restores no cache.
//!
//! In `crates-publish.yml`, `release.yml` and `docker-publish.yml` no
//! checkout leaves credentials in the repository's git configuration, and
//! `release.yml` grants write access to the one job that creates the release.

use serde_norway::Value;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const CRATES: &str = "crates-publish.yml";
const TOKEN: &str = "secrets.CRATES_TOKEN";
const UPLOAD: &str = "cargo publish --locked --allow-dirty --no-verify";
const PACKAGE: &str = "cargo package --locked --allow-dirty";

fn workflow(file: &str) -> Value {
    let path = format!(".github/workflows/{file}");
    let text = std::fs::read_to_string(format!("{ROOT}/{path}"))
        .unwrap_or_else(|e| panic!("{path} is not readable: {e}"));
    serde_norway::from_str(&text).unwrap_or_else(|e| panic!("{path} is not YAML: {e}"))
}

/// Every job of a workflow, by id.
fn jobs(file: &str) -> Vec<(String, Value)> {
    workflow(file)["jobs"]
        .as_mapping()
        .unwrap_or_else(|| panic!("{file} has jobs"))
        .iter()
        .map(|(id, job)| (id.as_str().unwrap().to_string(), job.clone()))
        .collect()
}

fn steps(job: &Value) -> Vec<Value> {
    job["steps"].as_sequence().cloned().unwrap_or_default()
}

fn text(step: &Value, key: &str) -> String {
    step[key].as_str().unwrap_or_default().to_string()
}

/// Whether any string under `v` contains `needle`.
fn mentions(v: &Value, needle: &str) -> bool {
    match v {
        Value::String(s) => s.contains(needle),
        Value::Mapping(m) => m.values().any(|v| mentions(v, needle)),
        Value::Sequence(s) => s.iter().any(|v| mentions(v, needle)),
        _ => false,
    }
}

/// Whether a `permissions` value grants any write access.
fn grants_write(permissions: &Value) -> bool {
    match permissions {
        Value::String(s) => s == "write-all",
        Value::Mapping(m) => m.values().any(|v| v.as_str() == Some("write")),
        _ => false,
    }
}

#[test]
fn the_registry_token_is_given_to_the_upload_step_alone() {
    let mut holders = Vec::new();
    let mut refused = Vec::new();
    for (job, body) in jobs(CRATES) {
        if mentions(&body["env"], "secrets.") {
            refused.push(format!("{job}: the job's environment names a secret"));
        }
        for step in steps(&body) {
            let name = text(&step, "name");
            let run = text(&step, "run");
            if run.contains("secrets.") || run.contains("--token") {
                refused.push(format!("{job} / {name}: its command line names a secret"));
            }
            if !mentions(&step, TOKEN) {
                continue;
            }
            holders.push(format!("{job} / {name}"));
            if !(run.trim() == UPLOAD && mentions(&step["env"], TOKEN)) {
                refused.push(format!(
                    "{job} / {name}: holds the token and runs `{}`",
                    run.trim()
                ));
            }
        }
    }
    assert!(refused.is_empty(), "{CRATES}: {refused:#?}");
    assert_eq!(
        holders,
        ["publish / Publish crate"],
        "the steps that hold the registry token"
    );
}

#[test]
fn a_job_that_holds_the_token_compiles_nothing_and_restores_no_cache() {
    let mut refused = Vec::new();
    for (job, body) in jobs(CRATES) {
        if !mentions(&body, TOKEN) {
            continue;
        }
        for step in steps(&body) {
            let name = text(&step, "name");
            let uses = text(&step, "uses");
            if uses.contains("rust-cache") || uses.starts_with("actions/cache") {
                refused.push(format!("{job} / {name}: restores a cache ({uses})"));
            }
            for line in text(&step, "run").lines().map(str::trim) {
                let uploads = line.starts_with("cargo publish ") && line.contains("--no-verify");
                if line.starts_with("cargo ") && !uploads {
                    refused.push(format!(
                        "{job} / {name}: `{line}` compiles in the token's job"
                    ));
                }
            }
        }
    }
    assert!(refused.is_empty(), "{CRATES}: {refused:#?}");
}

#[test]
fn the_packaged_crate_is_built_where_no_secret_is() {
    let verify = jobs(CRATES)
        .into_iter()
        .find(|(id, _)| id == "verify")
        .expect("the workflow has a verify job")
        .1;
    assert!(!mentions(&verify, "secrets."), "verify is given no secret");
    let packages = steps(&verify)
        .iter()
        .any(|step| text(step, "run").lines().any(|l| l.trim() == PACKAGE));
    assert!(
        packages,
        "verify runs `{PACKAGE}`, which builds the packaged crate"
    );
}

#[test]
fn no_checkout_keeps_credentials() {
    let mut refused = Vec::new();
    for file in [CRATES, "release.yml", "docker-publish.yml"] {
        for (job, body) in jobs(file) {
            for step in steps(&body) {
                if !text(&step, "uses").starts_with("actions/checkout@") {
                    continue;
                }
                if step["with"]["persist-credentials"].as_bool() != Some(false) {
                    refused.push(format!("{file} {job}"));
                }
            }
        }
    }
    assert!(
        refused.is_empty(),
        "checkouts that keep credentials: {refused:?}"
    );
}

#[test]
fn the_release_workflow_grants_write_to_the_release_job_alone() {
    let file = "release.yml";
    assert!(
        !grants_write(&workflow(file)["permissions"]),
        "{file} grants write access to every job"
    );
    let writers: Vec<String> = jobs(file)
        .into_iter()
        .filter(|(_, body)| grants_write(&body["permissions"]))
        .map(|(job, _)| job)
        .collect();
    assert_eq!(
        writers,
        ["create-release"],
        "{file}: the jobs with write access"
    );
}
