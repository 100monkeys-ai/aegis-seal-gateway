#!/usr/bin/env bash
# deployment/scripts/base-images.sh: every image pulled comes from
# ghcr.io/100monkeys-ai/ (third-party images through the image-mirror
# repository) or is built in the same job under localhost/, and every
# pulled image is pinned by digest.
# The fixtures quote shell and workflow text, so their `$` stays literal.
# shellcheck disable=SC2016

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/base-images.sh"
DIGEST="sha256:$(printf '0%.0s' {1..64})"

# check NAME CONTENT: write CONTENT to a file NAME in a fresh directory, run
# the guard on it, and leave its output in OUT and its status in RC.
check() {
  WORK="$(mktemp -d)"
  printf '%s\n' "$2" >"$WORK/$1"
  RC=0
  OUT="$(cd "$WORK" && bash "$SCRIPT" "$1" 2>&1)" || RC=$?
}

test_refuses_a_short_name_in_a_from() {
  check Dockerfile 'FROM node:22-alpine AS build'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "::error file=Dockerfile,line=1::FROM node:22-alpine names no registry" "the refusal"
  assert_contains "$OUT" "ghcr.io/100monkeys-ai/mirror/" "the suggestion"
}

test_refuses_docker_io_named_in_full() {
  check Dockerfile "FROM docker.io/library/python:3.12-slim@$DIGEST"
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "is pulled from docker.io" "the refusal"
}

test_refuses_a_mirror_image_not_pinned() {
  check Dockerfile 'FROM ghcr.io/100monkeys-ai/mirror/public.ecr.aws/docker/library/node:22-alpine'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "is not pinned by digest" "the refusal"
}

test_refuses_a_pinned_image_from_any_other_registry_and_names_its_mirror() {
  check Dockerfile "FROM public.ecr.aws/docker/library/node:22-alpine@$DIGEST AS builder
FROM quay.io/example/tool:1@$DIGEST
FROM ghcr.io/someone-else/tool:1@$DIGEST"
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "line=1::FROM public.ecr.aws/docker/library/node:22-alpine@$DIGEST is not from ghcr.io/100monkeys-ai/" "the ECR refusal"
  assert_contains "$OUT" "use ghcr.io/100monkeys-ai/mirror/public.ecr.aws/docker/library/node@$DIGEST" "the ECR mirror named, digest kept"
  assert_contains "$OUT" "line=2::FROM quay.io/example/tool:1@$DIGEST is not from ghcr.io/100monkeys-ai/" "the quay refusal"
  assert_contains "$OUT" "line=3::FROM ghcr.io/someone-else/tool:1@$DIGEST is not from ghcr.io/100monkeys-ai/" "another ghcr owner"
}

test_passes_a_pinned_image_an_earlier_stage_scratch_and_a_declared_arg() {
  check Dockerfile "ARG BASE_IMAGE=ghcr.io/100monkeys-ai/mirror/public.ecr.aws/docker/library/debian@$DIGEST
FROM ghcr.io/100monkeys-ai/mirror/public.ecr.aws/docker/library/node@$DIGEST AS builder
FROM builder AS app
FROM scratch
FROM \${BASE_IMAGE}
FROM localhost/nuclear-notes/app:cf-current"
  assert_eq 0 "$RC" "exit status: $OUT"
}

test_refuses_an_arg_default_and_an_undeclared_arg() {
  check Dockerfile 'ARG BASE_IMAGE=debian:bookworm-slim
FROM $OTHER'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "line=1::ARG BASE_IMAGE defaults to debian:bookworm-slim names no registry" "the ARG"
  assert_contains "$OUT" "line=2::FROM \$OTHER names an ARG this file does not declare" "the FROM"
}

test_refuses_a_job_service_image_with_no_registry() {
  check ci.yml '    services:
      postgres:
        image: pgvector/pgvector:pg16'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "line=3::image: pgvector/pgvector:pg16 names no registry" "the refusal"
}

test_passes_a_template_and_a_variable() {
  check ci.yml '        image: ${{ matrix.image }}
      - run: docker pull --platform linux/amd64 "$image"'
  assert_eq 0 "$RC" "exit status: $OUT"
}

test_refuses_the_image_of_a_docker_run_across_continuation_lines() {
  check ci.yml '      - run: |
          docker run -d --name smoke-postgres -p 127.0.0.1:5432:5432 \
            -e POSTGRES_USER=nuclear --network=host \
            pgvector/pgvector:pg16'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "line=2::the image pgvector/pgvector:pg16 names no registry" "the refusal, at the command's first line"
}

test_passes_a_run_of_an_image_built_in_the_job_under_localhost() {
  check ci.yml '          docker run --rm --user root localhost/app-image:ci find / -xdev
          podman run --rm --network none --userns keep-id:uid=1001,gid=1002 -v "$PWD/a:/b:ro" localhost/app-smoke-test:ci ls'
  assert_eq 0 "$RC" "exit status: $OUT"
}

test_refuses_a_local_tag_that_is_not_under_localhost() {
  check ci.yml '          docker run --rm app-image:ci du -sb node_modules'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "localhost/app-image:<tag> for an image built in the same job" "the suggestion"
}

test_refuses_setup_buildx_with_no_image_and_passes_it_with_one() {
  check ci.yml "      - uses: docker/setup-buildx-action@v3
      - name: Build
        uses: docker/build-push-action@v6
      - uses: docker/setup-buildx-action@v3
        with:
          driver-opts: image=ghcr.io/100monkeys-ai/mirror/public.ecr.aws/vend/moby/buildkit@$DIGEST"
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "line=1::docker/setup-buildx-action pulls moby/buildkit from docker.io" "the bare step"
  assert_contains "$OUT" "image=ghcr.io/100monkeys-ai/mirror/public.ecr.aws/vend/moby/buildkit@sha256:<digest>" "the suggestion"
  assert_not_contains "$OUT" "line=4::" "the step naming its image"
}

test_refuses_a_buildkit_image_not_pinned() {
  check ci.yml '      - uses: docker/setup-buildx-action@v3
        with:
          driver-opts: image=ghcr.io/100monkeys-ai/mirror/public.ecr.aws/vend/moby/buildkit:buildx-stable-1'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "line=3::image= ghcr.io/100monkeys-ai/mirror/public.ecr.aws/vend/moby/buildkit:buildx-stable-1 is not pinned by digest" "the refusal"
}

test_refuses_setup_qemu_with_no_image() {
  check ci.yml '      - uses: docker/setup-qemu-action@v3'
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "docker/setup-qemu-action pulls tonistiigi/binfmt from docker.io" "the refusal"
}

test_refuses_a_docker_pull_in_a_shell_script_and_skips_comments() {
  check pull.sh "# docker pull ubuntu:24.04 in a comment is not a pull
docker pull --platform linux/amd64 ubuntu:24.04"
  assert_eq 1 "$RC" "exit status"
  assert_contains "$OUT" "line=2::the image ubuntu:24.04 names no registry" "the refusal"
  assert_not_contains "$OUT" "line=1::" "the comment"
}

test_passes_our_own_images_and_a_mirror_image() {
  check ci.yml "        image: ghcr.io/100monkeys-ai/mirror/cgr.dev/chainguard/minio@$DIGEST
      - run: docker run -d --name s3 ghcr.io/100monkeys-ai/mirror/cgr.dev/chainguard/minio@$DIGEST server /data
      - run: docker pull ghcr.io/100monkeys-ai/nuclear-notes/app@$DIGEST"
  assert_eq 0 "$RC" "exit status: $OUT"
}


test_passes_an_unpinned_image_this_repository_publishes() {
  check Dockerfile 'FROM ghcr.io/100monkeys-ai/aegis-runtime:latest'
  assert_eq 0 "$RC" "exit status: $OUT"
}

test_passes_a_model_reference() {
  check runtime.yaml '        image: "model:speech-to-text/whisper-large-v3"'
  assert_eq 0 "$RC" "exit status: $OUT"
}

test_the_repository_passes() {
  local root
  root="$(cd "$(dirname "$SCRIPT")/../.." && pwd)"
  RC=0
  OUT="$(cd "$root" && bash "$SCRIPT" 2>&1)" || RC=$?
  assert_eq 0 "$RC" "the repository's images: $OUT"
}
