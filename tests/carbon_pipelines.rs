// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 100monkeys.ai
//! This repository's Carbon pipeline (zaru ITEM-1132; Carbon Forge ADR-0216,
//! ADR-0217 D2.2 and D4; zaru ADR-0229).
//!
//! `.carbon/pipelines/aegis-seal-gateway-ci.yaml` is the checks of
//! `.github/workflows/*.yml` translated onto AEGIS: one inline manifest that
//! Carbon Forge dispatches on every landing and every cut, and on a lane
//! only when a person or an agent asks (`on: manual`), never on each of its
//! patches. These
//! tests read it as Carbon Forge's pipeline reader takes it: exactly the keys
//! `name`, `on`, `concurrency` and `spec`, `name` the file's, `spec` an inline
//! manifest of kind Workflow. The pipeline is named for the tree, because a
//! pipeline name is unique in a workspace (Carbon SCM R12.1) and
//! aegis-orchestrator's is `ci`.
//!
//! Every job of every GitHub workflow is in [`JOBS`]: translated, naming the
//! state that runs it, or not yet or kept on GitHub, naming why. A job added to a workflow
//! without its entry fails here, as does an entry naming a job or a state
//! that is not there.

use serde_norway::{Mapping, Value};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

/// The pipeline's name, and its file's under `.carbon/pipelines`.
const PIPELINE: &str = "aegis-seal-gateway-ci";

/// What became of a GitHub job.
enum Job {
    /// Translated: the state of the pipeline that runs it.
    State(&'static str),
    /// Not translated yet, and why.
    NotYet(&'static str),
    /// Stays on GitHub after the cutover too, and why.
    OnGitHub(&'static str),
}

use Job::{NotYet, OnGitHub, State};

/// Every job of `.github/workflows`, by workflow file and job id.
const JOBS: &[(&str, &str, Job)] = &[
    ("ci.yml", "check", State("CHECK")),
    ("ci.yml", "fmt", State("FMT")),
    ("ci.yml", "test", State("TEST")),
    (
        "docs-verification.yml",
        "verify-docs",
        State("VERIFY_DOCS"),
    ),
    ("security.yml", "rust-audit", State("RUST_AUDIT")),
    (
        "codeql.yml",
        "codeql",
        OnGitHub("the licence of CodeQL allows it in a pipeline only for open source hosted on GitHub.com; it scans each cut on the mirror, after the cutover too (ADR-0229 D1.6, zaru ITEM-719)"),
    ),
    (
        "docker-pr.yml",
        "build",
        NotYet("the Dockerfile copies aegis-seal-gateway/ from a context one directory above the tree, as GitHub checks out; an image.build's context lies in the run's tree, so it waits for the image step at the cutover"),
    ),
    (
        "docker-publish.yml",
        "newest",
        NotYet("asks which commit is main's newest for the publish that follows, and moves with it at the cutover"),
    ),
    (
        "docker-publish.yml",
        "build-and-push",
        NotYet("publishing the image waits for the cutover (ADR-0229 D2)"),
    ),
    (
        "docker-publish.yml",
        "deploy",
        NotYet("becomes a Subworkflow of the registered aegis-deploy workflow at the cutover"),
    ),
    (
        "crates-publish.yml",
        "verify",
        NotYet("runs on a version tag only, ahead of the crates.io publish it guards, and moves with that publish at the cutover"),
    ),
    (
        "crates-publish.yml",
        "publish",
        NotYet("publishing to crates.io waits for the cutover (ADR-0229 D2)"),
    ),
    (
        "crates-publish.yml",
        "publish-docs",
        NotYet("follows the crates.io publish at the cutover"),
    ),
    (
        "crates-publish.yml",
        "publish-summary",
        NotYet("reports the crates.io publish, and moves with it at the cutover"),
    ),
    (
        "release.yml",
        "build-linux",
        NotYet("release binaries are built on a version tag for the GitHub release, which stays on GitHub until the cutover"),
    ),
    (
        "release.yml",
        "build-macos",
        NotYet("needs a macOS runner, which AEGIS has not; the GitHub release stays on GitHub until the cutover"),
    ),
    (
        "release.yml",
        "create-release",
        NotYet("creates the GitHub release, which stays on GitHub until the cutover"),
    ),
];

fn read(path: &str) -> String {
    std::fs::read_to_string(format!("{ROOT}/{path}"))
        .unwrap_or_else(|e| panic!("{path} is not readable: {e}"))
}

fn pipeline() -> Mapping {
    let path = format!(".carbon/pipelines/{PIPELINE}.yaml");
    let doc: Value =
        serde_norway::from_str(&read(&path)).unwrap_or_else(|e| panic!("{path} is not YAML: {e}"));
    match doc {
        Value::Mapping(m) => m,
        other => panic!("{path} is not a mapping: {other:?}"),
    }
}

fn spec() -> Mapping {
    match pipeline().get("spec") {
        Some(Value::Mapping(m)) => m.clone(),
        other => panic!("{PIPELINE}'s spec is not a manifest: {other:?}"),
    }
}

fn states() -> Mapping {
    spec()["spec"]["states"]
        .as_mapping()
        .expect("the manifest has states")
        .clone()
}

/// Every workflow file and its job ids.
fn github_jobs() -> Vec<(String, String)> {
    let mut files: Vec<String> = std::fs::read_dir(format!("{ROOT}/.github/workflows"))
        .expect(".github/workflows exists")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|f| f.ends_with(".yml") || f.ends_with(".yaml"))
        .collect();
    files.sort();
    let mut jobs = Vec::new();
    for file in files {
        let workflow: Value =
            serde_norway::from_str(&read(&format!(".github/workflows/{file}"))).unwrap();
        for job in workflow["jobs"]
            .as_mapping()
            .unwrap_or_else(|| panic!("{file} has jobs"))
            .keys()
        {
            jobs.push((file.clone(), job.as_str().unwrap().to_string()));
        }
    }
    jobs
}

/// Under `set -e` a command in front of `&&` may fail without ending the
/// script. A step whose copy of the tree failed on one file went on in a
/// folder without its files, and failed later with a sentence about another
/// thing (aegis-architecture ITEM-566). So the copy stands on a line of its
/// own.
#[test]
fn no_step_copies_its_tree_in_front_of_and() {
    let dir = format!("{ROOT}/.carbon/pipelines");
    for file in std::fs::read_dir(dir).unwrap() {
        let path = file.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let hidden: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("cp ") && line.contains("&&"))
            .collect();
        assert!(hidden.is_empty(), "{}: {hidden:?}", path.display());
    }
}

#[test]
fn the_pipelines_are_this_trees_ci_and_nothing_else() {
    let mut names: Vec<String> = std::fs::read_dir(format!("{ROOT}/.carbon/pipelines"))
        .expect(".carbon/pipelines exists")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, [format!("{PIPELINE}.yaml")]);
}

#[test]
fn the_envelope_is_what_carbon_forge_reads() {
    let pipeline = pipeline();
    let mut keys: Vec<String> = pipeline
        .keys()
        .map(|k| k.as_str().expect("a string key").to_string())
        .collect();
    keys.sort();
    assert_eq!(keys, ["concurrency", "name", "on", "spec"]);
    assert_eq!(pipeline.get("name").and_then(Value::as_str), Some(PIPELINE));
    assert_eq!(
        spec().get("kind").and_then(Value::as_str),
        Some("Workflow"),
        "spec must be an inline AEGIS manifest of kind Workflow"
    );
}

/// A cut's candidate starts a run, so what is cut has been tested. A lane's
/// patch, a landing and the cut itself start none: a lane is run when asked
/// (zaru ITEM-1341). No trigger has a filter.
#[test]
fn only_a_cuts_candidate_starts_a_run_by_itself() {
    let on = match pipeline().get("on") {
        Some(Value::Mapping(m)) => m.clone(),
        other => panic!("{PIPELINE}'s on is not a mapping: {other:?}"),
    };
    let mut events: Vec<&str> = on.keys().map(|k| k.as_str().unwrap()).collect();
    events.sort();
    assert_eq!(events, ["cut.prepared", "manual"]);
    for (event, filters) in &on {
        let filters = filters.as_mapping().cloned().unwrap_or_default();
        assert!(
            filters.is_empty(),
            "{} filters {:?}: every candidate runs {PIPELINE}",
            event.as_str().unwrap(),
            filters
        );
    }
}

/// The steps run one after another: of every two, one waits for the other.
/// They share one large server with the other trees' runs (zaru ITEM-1341).
#[test]
fn the_steps_run_one_after_another() {
    let states = states();
    let mut waits_for = std::collections::BTreeMap::new();
    for name in states.keys() {
        let mut before = std::collections::BTreeSet::new();
        let mut ask = vec![name.as_str().unwrap().to_string()];
        while let Some(state) = ask.pop() {
            let needs = states[state.as_str()]
                .get("needs")
                .and_then(Value::as_sequence)
                .cloned()
                .unwrap_or_default();
            for need in needs {
                let need = need.as_str().unwrap().to_string();
                if before.insert(need.clone()) {
                    ask.push(need);
                }
            }
        }
        waits_for.insert(before.len(), name.as_str().unwrap().to_string());
    }
    // One step waits for none, one for one, one for two and so on.
    assert_eq!(
        waits_for.len(),
        states.len(),
        "steps start together; one of each number waited for: {waits_for:?}"
    );
}

/// `text`, a whole number of `Mi` or `Gi`, in MiB.
fn mebibytes(text: &str) -> u64 {
    let (number, unit) = match text.strip_suffix("Gi") {
        Some(number) => (number, 1024),
        None => (text.strip_suffix("Mi").expect("Mi or Gi"), 1),
    };
    number.parse::<u64>().expect("a whole number") * unit
}

/// A step takes room for itself and its services together, and the large
/// server lends 7 CPUs and 16 GiB. At 4 CPUs and 10 GiB a step leaves room for
/// another tree's beside it. A step or service that names no size counts as
/// 1 CPU and 2 GiB, so each names its own (zaru ITEM-1939).
#[test]
fn a_step_and_its_services_ask_for_at_most_four_cpus_and_ten_gibibytes() {
    for (name, state) in &states() {
        if state["kind"].as_str() != Some("ContainerRun") {
            continue;
        }
        let services = state
            .get("services")
            .and_then(Value::as_sequence)
            .cloned()
            .unwrap_or_default();
        let (mut cpu, mut memory) = (0, 0);
        for part in std::iter::once(state).chain(&services) {
            let resources = part
                .get("resources")
                .unwrap_or_else(|| panic!("{name:?} has a part without a size: {part:?}"));
            cpu += resources["cpu"].as_u64().expect("a number of millicores");
            memory += mebibytes(resources["memory"].as_str().expect("an amount of memory"));
        }
        assert!(
            cpu <= 4_000 && memory <= 10 * 1024,
            "{name:?} asks for {cpu} millicores and {memory} MiB"
        );
    }
}

/// The hours a step waits for room count against the run, and a run that names
/// no limit has six (AEGIS ADR-015, Update of 2026-12-23; zaru ITEM-1939).
#[test]
fn a_run_may_wait_for_room_for_hours() {
    assert_eq!(spec()["spec"]["timeout"].as_str(), Some("12h"));
}

/// The first lines of every step: the most memory it used, printed at its
/// end; the tree, or it fails, since an empty one could pass and say nothing;
/// and the number of files it sees (zaru ITEM-1341).
#[test]
fn every_step_begins_by_saying_what_it_saw() {
    let first = [
        "set -eu",
        "trap 'echo \"memory-peak $(cat /sys/fs/cgroup/memory.peak || echo unknown)\"' EXIT",
        "[ -n \"$(ls -A /workspace)\" ] || { echo \"the tree is not mounted\"; exit 1; }",
        "echo \"tree-files $(find /workspace ! -type d | wc -l)\"",
    ]
    .join("\n");
    let mut silent = Vec::new();
    for (name, state) in &states() {
        if state["kind"].as_str() != Some("ContainerRun") {
            continue;
        }
        let script = state["command"][0].as_str().unwrap_or_default();
        if !script.starts_with(&first) {
            silent.push(name.as_str().unwrap().to_string());
        }
    }
    assert!(silent.is_empty(), "{silent:?} do not");
}

/// The manifest starts at START, and every other state needs states that
/// exist, so none is unreachable.
#[test]
fn every_state_starts_from_start() {
    assert_eq!(spec()["spec"]["initial_state"].as_str(), Some("START"));
    let states = states();
    assert!(states.contains_key("START"), "the manifest has no START");
    for (name, state) in &states {
        let name = name.as_str().unwrap();
        if name == "START" {
            continue;
        }
        let needs = state["needs"]
            .as_sequence()
            .unwrap_or_else(|| panic!("{name} needs nothing, so it never starts"));
        assert!(
            !needs.is_empty(),
            "{name} needs nothing, so it never starts"
        );
        for need in needs {
            let need = need.as_str().unwrap();
            assert!(
                states.contains_key(need),
                "{name} needs {need}, which is no state"
            );
        }
    }
}

/// The cutover removes the workflows whose jobs run on Carbon. CodeQL has no
/// such job, so it needs a file of its own that starts by itself. Removing that
/// file fails here, so the scan cannot end unnoticed.
#[test]
fn codeql_stays_on_github_in_a_workflow_that_needs_no_other() {
    let workflow: Value =
        serde_norway::from_str(&read(".github/workflows/codeql.yml")).expect("codeql.yml is YAML");
    let keys = |v: &Value| -> Vec<String> {
        let mut keys: Vec<String> = v
            .as_mapping()
            .expect("a mapping")
            .keys()
            .map(|k| k.as_str().expect("a string key").to_string())
            .collect();
        keys.sort();
        keys
    };
    assert_eq!(keys(&workflow["on"]), ["pull_request", "push", "schedule"]);
    let every_push: Value = serde_norway::from_str("branches: [main]").unwrap();
    assert_eq!(workflow["on"]["push"], every_push);
    assert_eq!(keys(&workflow["jobs"]), ["codeql"]);

    let job = &workflow["jobs"]["codeql"];
    assert_eq!(keys(job), ["name", "permissions", "runs-on", "steps"]);
    assert_eq!(
        job["permissions"]["security-events"].as_str(),
        Some("write")
    );
    let steps = job["steps"].as_sequence().expect("codeql has steps");
    let actions: Vec<&str> = steps
        .iter()
        .filter_map(|s| s["uses"].as_str()?.split('@').next())
        .collect();
    assert_eq!(
        actions,
        [
            "actions/checkout",
            "github/codeql-action/init",
            "github/codeql-action/analyze"
        ]
    );
    assert_eq!(steps[1]["with"]["languages"].as_str(), Some("actions"));
}

#[test]
fn every_github_job_has_its_state_or_a_reason() {
    let jobs = github_jobs();
    let missing: Vec<String> = jobs
        .iter()
        .filter(|(file, job)| !JOBS.iter().any(|(f, j, _)| f == file && j == job))
        .map(|(file, job)| format!("{file} {job}"))
        .collect();
    assert!(
        missing.is_empty(),
        "GitHub jobs with no state and no reason: {missing:?}"
    );
    let states = states();
    for (file, job, what) in JOBS {
        assert!(
            jobs.iter().any(|(f, j)| f == file && j == job),
            "JOBS names {file} {job}, which .github/workflows has not"
        );
        match what {
            State(state) => assert!(
                states.contains_key(*state),
                "{file} {job} is translated to {state}, which {PIPELINE} has not"
            ),
            NotYet(reason) | OnGitHub(reason) => assert!(
                !reason.trim().is_empty(),
                "{file} {job} is not translated and names no reason"
            ),
        }
    }
}

/// `cargo fmt --all` formats the local path dependencies too, and
/// `vendor/aegis-proto` is one: a linked tree at a pinned cut, which no change
/// here can mend. A layout fault in that cut stopped this tree's candidate
/// before anything of it was tested (aegis-architecture ITEM-660). aegis-proto's
/// own pipeline checks its layout where it is changed. So the pipeline's step
/// and GitHub's job check this package alone.
#[test]
fn the_format_check_reads_this_trees_code_alone() {
    let fmt = states().get("FMT").expect("FMT is a state")["command"][0]
        .as_str()
        .expect("FMT has a command")
        .to_string();
    let workflow: Value = serde_norway::from_str(&read(".github/workflows/ci.yml")).unwrap();
    let job: Vec<String> = workflow["jobs"]["fmt"]["steps"]
        .as_sequence()
        .expect("ci.yml's fmt has steps")
        .iter()
        .filter_map(|step| step["run"].as_str())
        .map(str::to_string)
        .collect();
    for (place, script) in [("FMT", fmt), ("ci.yml fmt", job.join("\n"))] {
        let checks: Vec<&str> = script
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("cargo fmt"))
            .collect();
        assert_eq!(
            checks,
            ["cargo fmt -- --check"],
            "{place} must check this package's layout alone, never a linked tree's"
        );
    }
}

/// The Debian images' apt reads deb.debian.org over http, on port 80, and the
/// `apt-debian` preset admits deb.debian.org on 443 alone, as TLS (AEGIS
/// ADR-169 D5): a state that runs apt-get on such an image points apt at
/// https first, or the network layer refuses every fetch and the state
/// fails (zaru ITEM-1343).
const APT_OVER_HTTPS: &str =
    "sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources";

#[test]
fn apt_fetches_over_https_as_the_apt_debian_preset_admits() {
    let states = states();
    let mut refused = Vec::new();
    for (name, state) in &states {
        let name = name.as_str().unwrap_or("?");
        let command: Vec<&str> = state["command"]
            .as_sequence()
            .map(|c| c.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let command = command.join("\n");
        let Some(apt) = command.find("apt-get") else {
            continue;
        };
        match command.find(APT_OVER_HTTPS) {
            Some(https) if https < apt => {}
            _ => refused.push(name.to_string()),
        }
    }
    assert!(
        refused.is_empty(),
        "states that run apt-get before `{APT_OVER_HTTPS}`: {refused:?}"
    );
}

/// utoipa-swagger-ui's build script downloads Swagger UI from GitHub with the
/// `curl` program, which GitHub's runner carries and the slim Rust image does
/// not, and GitHub sends that download on to codeload.github.com. So every
/// state that compiles the crate installs curl and may reach both hosts
/// (zaru ITEM-1341).
#[test]
fn a_state_that_builds_the_crate_can_fetch_swagger_ui() {
    if !read("Cargo.toml").contains("utoipa-swagger-ui") {
        return;
    }
    let states = states();
    let mut cannot = Vec::new();
    let mut builds = 0;
    for (name, state) in &states {
        let command = state["command"][0].as_str().unwrap_or_default();
        if !["cargo check", "cargo clippy", "cargo test", "cargo doc"]
            .iter()
            .any(|build| command.contains(build))
        {
            continue;
        }
        builds += 1;
        let curl = command
            .lines()
            .any(|l| l.contains("apt-get install") && l.split_whitespace().any(|p| p == "curl"));
        let reaches = |host: &str| {
            state["network"]["egress"]
                .as_sequence()
                .is_some_and(|rules| rules.iter().any(|rule| rule["host"].as_str() == Some(host)))
        };
        if !(curl && reaches("github.com") && reaches("codeload.github.com")) {
            cannot.push(name.as_str().unwrap_or("?").to_string());
        }
    }
    assert!(builds > 0, "no state builds the crate");
    assert!(
        cannot.is_empty(),
        "states that build the crate and cannot fetch Swagger UI: {cannot:?}"
    );
}

/// The graceful shutdown test signals its own process with the `kill`
/// program, which GitHub's runner carries and the slim Rust image does not:
/// Debian ships it in procps (zaru ITEM-1684).
#[test]
fn test_installs_the_kill_program_its_tests_run() {
    if !read("src/main.rs").contains("Command::new(\"kill\")") {
        return;
    }
    let states = states();
    let command = states.get("TEST").expect("TEST is a state")["command"][0]
        .as_str()
        .expect("TEST has a command");
    let installs = command
        .lines()
        .any(|l| l.contains("apt-get install") && l.split_whitespace().any(|p| p == "procps"));
    assert!(installs, "TEST runs `kill` and installs no procps");
}

/// `cargo install` refuses a binary that is already in its root and that its
/// record there does not name. So the audit's own root is cached whole, the
/// record with the binary, never cargo's bin directory alone, or every run
/// after the first fails (zaru ITEM-1343, ITEM-1684).
#[test]
fn the_audit_tool_is_cached_with_its_install_record() {
    let states = states();
    let audit = states.get("RUST_AUDIT").expect("RUST_AUDIT is a state");
    let command = audit["command"][0]
        .as_str()
        .expect("RUST_AUDIT has a command");
    assert!(
        command.contains("cargo install cargo-audit --locked --root /cache/tools"),
        "RUST_AUDIT does not install cargo-audit into a root of its own: {command}"
    );
    let cached: Vec<&str> = audit["cache"]["paths"]
        .as_sequence()
        .map(|p| p.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(
        cached.contains(&"/cache/tools") && !cached.contains(&"/usr/local/cargo/bin"),
        "RUST_AUDIT does not cache /cache/tools whole: {cached:?}"
    );
}

/// GitHub's audit gives its verdict by cargo-audit's own exit status: red for
/// a vulnerability, green with a printed warning for anything less, on a
/// schedule as on a push. It writes nothing to GitHub, so no setting of the
/// repository, such as issues switched off, can fail it (zaru ITEM-2564).
#[test]
fn githubs_audit_needs_only_to_read_the_tree() {
    let workflow: Value = serde_norway::from_str(&read(".github/workflows/security.yml")).unwrap();
    let job = &workflow["jobs"]["rust-audit"];
    let granted: Vec<(&str, &str)> = job["permissions"]
        .as_mapping()
        .expect("rust-audit names its permissions")
        .iter()
        .filter_map(|(scope, access)| Some((scope.as_str()?, access.as_str()?)))
        .collect();
    assert_eq!(granted, [("contents", "read")]);

    let steps = job["steps"].as_sequence().expect("rust-audit has steps");
    let actions: Vec<&str> = steps.iter().filter_map(|s| s["uses"].as_str()).collect();
    assert!(
        actions.iter().all(|a| a.starts_with("actions/checkout@")),
        "rust-audit uses an action beside the checkout: {actions:?}"
    );
    let pins = |run: &str| run.contains("sha256sum --check --strict");
    assert!(
        steps.iter().any(|s| s["run"].as_str().is_some_and(pins)),
        "rust-audit does not check the archive it runs"
    );
    let audit = steps.last().expect("rust-audit has a last step");
    assert_eq!(
        audit["run"].as_str().map(str::trim),
        Some("\"$RUNNER_TEMP/bin/cargo-audit\" audit"),
        "rust-audit does not end with the audit's own exit status"
    );
    assert!(audit.get("continue-on-error").is_none());
    assert!(job.get("continue-on-error").is_none());
}

/// Every image a state or service pulls is ours or our mirror's
/// (scripts/ci/base-images.sh), or a template naming a built image.
#[test]
fn every_image_is_pulled_from_our_registry() {
    fn walk(v: &Value, at: &str, out: &mut Vec<String>) {
        match v {
            Value::Mapping(m) => {
                for (k, v) in m {
                    let k = k.as_str().unwrap_or("?");
                    if k == "image" {
                        if let Some(image) = v.as_str() {
                            if !image.contains("{{") && !image.starts_with("ghcr.io/100monkeys-ai/")
                            {
                                out.push(format!("{at}.{k}: {image}"));
                            }
                        }
                    }
                    walk(v, &format!("{at}.{k}"), out);
                }
            }
            Value::Sequence(s) => {
                for (i, v) in s.iter().enumerate() {
                    walk(v, &format!("{at}[{i}]"), out);
                }
            }
            _ => {}
        }
    }
    let mut refused = Vec::new();
    walk(&Value::Mapping(spec()), "spec", &mut refused);
    assert!(
        refused.is_empty(),
        "images not from ghcr.io/100monkeys-ai/: {refused:?}"
    );
}
