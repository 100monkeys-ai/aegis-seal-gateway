// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 100monkeys.ai
//! `docker-publish.yml` says which digest it published for a commit, in the names
//! of two artifacts, so that a deploy from Carbon names a cut and runs that
//! digest (zaru ITEM-2018). Carbon Forge reads the names:
//! `published-image.<image>.sha256-<64 hex digits>`, in the run that
//! `published-image.commit-<commit>` finds.

use serde_norway::Value;
use std::path::Path;

fn publish_steps() -> Vec<Value> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/docker-publish.yml");
    let workflow: Value = serde_norway::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    workflow["jobs"]["build-and-push"]["steps"]
        .as_sequence()
        .expect("the publish job has steps")
        .clone()
}

/// The steps that upload an artifact Carbon Forge reads, by position.
fn records(steps: &[Value]) -> Vec<(usize, &str)> {
    steps
        .iter()
        .enumerate()
        .filter_map(|(at, step)| Some((at, step["with"]["name"].as_str()?)))
        .filter(|(_, name)| name.starts_with("published-image."))
        .collect()
}

#[test]
fn the_images_digest_and_its_commit_are_recorded_after_its_push() {
    let steps = publish_steps();
    let records = records(&steps);
    let names: Vec<&str> = records.iter().map(|(_, name)| *name).collect();
    assert_eq!(
        names,
        [
            "published-image.aegis-seal-gateway.sha256-${{ steps.published.outputs.hex }}",
            "published-image.commit-${{ env.SOURCE_SHA }}",
        ]
    );
    let pushed = steps
        .iter()
        .position(|step| step["id"].as_str() == Some("build"))
        .expect("no step has the id build");
    for (at, name) in records {
        assert!(pushed < at, "{name} is recorded before the push");
        assert!(
            steps[at]["uses"]
                .as_str()
                .unwrap()
                .starts_with("actions/upload-artifact@"),
            "{name} is not uploaded"
        );
    }
}

#[test]
fn the_digest_comes_from_the_push() {
    let steps = publish_steps();
    let digest = steps
        .iter()
        .find(|step| step["id"].as_str() == Some("published"))
        .expect("no step has the id published");
    assert_eq!(
        digest["env"]["DIGEST"].as_str(),
        Some("${{ steps.build.outputs.digest }}")
    );
}
