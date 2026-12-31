// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 100monkeys.ai
//! `docker-publish.yml` publishes and deploys only main's newest commit
//! (`scripts/ci/deploy-gate.sh`). It starts whenever a CI run on main ends,
//! an older commit's run started again among them, so it asks which commit is
//! the newest before the image is built and again before the deploy, inside
//! the deploy's concurrency group.

use std::process::Command;

use serde_norway::Value;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const NEWEST: &str = "96ccafd4bdb341d585f2ee0a273402981108d431";
const OLDER: &str = "596e820b3e2a9a554e988c767e4ae4b70c17fc5b";

/// The gate's answer for `source` while main's newest commit is `head`:
/// whether it succeeded, and what it printed and put out.
fn gate(source: &str, head: &str) -> (bool, String) {
    let out = Command::new("bash")
        .arg(format!("{ROOT}/scripts/ci/deploy-gate.sh"))
        .env("GITHUB_OUTPUT", "/dev/stdout")
        .env("SOURCE_SHA", source)
        .env("HEAD_SHA", head)
        .output()
        .expect("bash runs");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    (out.status.success(), said)
}

fn jobs() -> Value {
    let path = format!("{ROOT}/.github/workflows/docker-publish.yml");
    let text = std::fs::read_to_string(path).expect("docker-publish.yml is there");
    let doc: Value = serde_norway::from_str(&text).expect("docker-publish.yml is YAML");
    doc["jobs"].clone()
}

/// The `run` scripts of a job's steps, "" for a step that uses an action.
fn scripts(job: &Value) -> Vec<String> {
    let steps = job["steps"].as_sequence().expect("the job has steps");
    steps
        .iter()
        .map(|step| step["run"].as_str().unwrap_or("").to_string())
        .collect()
}

#[test]
fn mains_newest_commit_deploys() {
    let (ok, said) = gate(NEWEST, NEWEST);
    assert!(ok, "{said}");
    assert!(said.contains("deploy=true"), "{said}");
}

#[test]
fn an_older_commit_is_skipped_and_both_are_named() {
    let (ok, said) = gate(OLDER, NEWEST);
    assert!(ok, "{said}");
    assert!(said.contains("deploy=false"), "{said}");
    assert!(!said.contains("deploy=true"), "{said}");
    assert!(said.contains(OLDER) && said.contains(NEWEST), "{said}");
}

#[test]
fn an_unknown_commit_is_an_error_and_never_a_deploy() {
    for (source, head) in [(NEWEST, ""), ("", NEWEST), ("main", "main")] {
        let (ok, said) = gate(source, head);
        assert!(!ok, "{source:?} {head:?}: {said}");
        assert!(!said.contains("deploy=true"), "{said}");
    }
}

#[test]
fn the_image_is_built_only_for_mains_newest_commit() {
    let jobs = jobs();
    let newest = &jobs["newest"];
    let asks = scripts(newest)
        .iter()
        .any(|run| run.contains("scripts/ci/deploy-gate.sh"));
    assert!(asks, "the job newest asks the gate");
    let started = newest["if"].as_str().unwrap_or("");
    assert!(
        started.contains("workflow_run.conclusion == 'success'"),
        "newest follows a green CI run only: {started}"
    );

    let build = &jobs["build-and-push"];
    assert_eq!(build["needs"][0].as_str(), Some("newest"));
    let built = build["if"].as_str().unwrap_or("");
    assert!(
        built.contains("needs.newest.outputs.deploy == 'true'"),
        "the image waits for the gate's answer: {built}"
    );
}

#[test]
fn the_deploy_asks_again_before_it_dispatches() {
    let deploy = &jobs()["deploy"];
    let runs = scripts(deploy);
    let place = |text: &str| runs.iter().position(|run| run.contains(text));
    let asked = place("scripts/ci/deploy-gate.sh").expect("the deploy asks the gate");
    let sent = place("gh workflow run deploy-pod.yml").expect("the deploy dispatches");
    assert!(asked < sent, "the gate comes first");
    assert_eq!(
        deploy["steps"][sent]["if"].as_str(),
        Some("steps.gate.outputs.deploy == 'true'")
    );
}
