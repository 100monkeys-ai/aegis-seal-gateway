#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 100monkeys.ai
#
# The functions read FILE and print its name in a message; they never write it.
# shellcheck disable=SC2094
# Every image pulled comes from ghcr.io/100monkeys-ai/, pinned by digest when
# it is a third-party image.
#
# Third-party images come from the central mirror,
# ghcr.io/100monkeys-ai/mirror/<registry>/<path>@sha256:<digest>, which the
# 100monkeys-ai/image-mirror repository copies from upstream by digest. No
# runner pulls from Docker Hub, public.ecr.aws, quay.io or any other
# registry: on 2026-12-16 Docker Hub refused GitHub's runners and
# public.ecr.aws answered them with 429. The mirror is the stand-in until
# AEGIS's artifact registry (ADR-163) exists.
#
# An image this repository builds and runs on the same machine is tagged
# under `localhost/`. An image we publish ourselves
# (ghcr.io/100monkeys-ai/<name>, not under mirror/) may keep the tag it
# already had. A mirror reference is pinned by digest. A `model:` reference
# is a speech model the runtime resolves, not a registry pull.
#
# Passed without a check: `scratch`, an earlier stage of the same Dockerfile,
# an `${ARG}` the Dockerfile declares, and a reference holding `$` or `{{`,
# whose value is set elsewhere.
#
# Checked:
# - every Dockerfile `FROM`, and the default of every `ARG` whose name holds
#   IMAGE or BASE;
# - every `image:` key of a YAML file, the literal a template falls back to,
#   the `default:` of an input whose name ends in `image`, and every
#   `image=` of a BuildKit driver-opts;
# - the image of every `docker`/`podman` `run`, `create` and `pull`;
# - every Rust `const` whose name ends in IMAGE.
#
# In:  the files to check as arguments (`.yml`/`.yaml` read as YAML, `.rs` as
#      Rust, `.sh` as a shell script, any other as a Dockerfile); none checks
#      the Dockerfiles, workflows, templates, compose files and image consts
#      of this repository. scripts/ci/tests/ holds fixtures and is excluded.
# Out: one ::error:: line per refused reference, naming file and line; exit 1
#      if there is any, 0 otherwise.
set -euo pipefail

refused=0

refuse() {
  echo "::error file=$1,line=$2::$3"
  refused=1
}

MIRROR=ghcr.io/100monkeys-ai/mirror

# suggest REF: where a third-party image goes instead: its mirror, with the
# digest REF pins (or a placeholder), or localhost/ if built in the same job.
suggest() {
  local ref="$1" path digest="sha256:<digest>" host
  [[ "$ref" =~ @(sha256:[0-9a-f]{64})$ ]] && digest="${BASH_REMATCH[1]}"
  path="${ref%%@*}"
  host="${path%%/*}"
  if [[ "$path" != */* || ! ("$host" == *.* || "$host" == *:*) ]]; then
    [[ "$path" == */* ]] || path="library/$path"
    path="docker.io/$path"
  fi
  case "${path%%/*}" in
    index.docker.io | registry-1.docker.io | registry.hub.docker.com) path="docker.io/${path#*/}" ;;
  esac
  # The tag is dropped: the digest names the image.
  local last="${path##*/}"
  [[ "$last" == *:* ]] && path="${path%:*}"
  echo "use ${MIRROR}/${path}@${digest} (add it to 100monkeys-ai/image-mirror's images.yaml if it is not there), or localhost/${last%%:*}:<tag> for an image built in the same job"
}

# check_ref FILE LINE REF WHERE: refuse REF unless it is allowed.
check_ref() {
  local file="$1" line="$2" ref="$3" where="$4" host
  ref="${ref#\"}"
  ref="${ref%\"}"
  ref="${ref#\'}"
  ref="${ref%\'}"
  [[ -z "$ref" ]] && return 0
  # shellcheck disable=SC2016
  [[ "$ref" == *'$'* || "$ref" == *'{{'* ]] && return 0
  [[ "$ref" == model:* || "$ref" == "model:" ]] && return 0
  host="${ref%%/*}"
  if [[ "$ref" != */* || ! ("$host" == *.* || "$host" == *:* || "$host" == localhost) ]]; then
    refuse "$file" "$line" "$where $ref names no registry, so it is pulled from docker.io; $(suggest "$ref")"
    return 0
  fi
  case "$host" in
    localhost) return 0 ;;
    docker.io | index.docker.io | registry-1.docker.io | registry.hub.docker.com)
      refuse "$file" "$line" "$where $ref is pulled from docker.io; $(suggest "$ref")"
      return 0
      ;;
  esac
  if [[ "$ref" != ghcr.io/100monkeys-ai/* ]]; then
    refuse "$file" "$line" "$where $ref is not from ghcr.io/100monkeys-ai/; $(suggest "$ref")"
    return 0
  fi
  # Images we publish may keep their tag. The mirror is pinned by digest.
  if [[ "$ref" == ghcr.io/100monkeys-ai/mirror/* ]]; then
    [[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]] ||
      refuse "$file" "$line" "$where $ref is not pinned by digest; append @sha256:<digest>"
  fi
}

# check_command FILE LINE TEXT: the image of each docker/podman run, create
# or pull in TEXT, one logical shell line.
check_command() {
  local file="$1" line="$2" text="$3" rest tok expect_value
  local -a words
  while [[ "$text" =~ (^|[^A-Za-z0-9_-])(docker|podman)[[:space:]]+(run|create|pull)[[:space:]](.*)$ ]]; do
    rest="${BASH_REMATCH[4]}"
    text="$rest"
    read -r -a words <<<"$rest"
    expect_value=0
    for tok in "${words[@]}"; do
      if ((expect_value)); then
        expect_value=0
        continue
      fi
      case "$tok" in
        --rm | --detach | --interactive | --tty | --privileged | --read-only | --init | --quiet | --all-tags) continue ;;
        --*=*) continue ;;
        --*) expect_value=1 ;;
        -d | -i | -t | -it | -ti | -q | -a) continue ;;
        -*) expect_value=1 ;;
        *)
          check_ref "$file" "$line" "$tok" "the image"
          break
          ;;
      esac
    done
  done
}

# check_lines FILE YAML: every docker/podman command in FILE, joining lines
# that end with a backslash; YAML=1 also checks image: keys and image= opts.
check_lines() {
  local file="$1" yaml="$2" n=0 start=0 raw logical="" action="" action_line=0 action_image=0
  local image indent key_indent=-1
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    n=$((n + 1))
    raw="${raw%$'\r'}"
    [[ "$raw" =~ ^[[:space:]]*# ]] && continue
    if [[ "$yaml" == 1 ]]; then
      [[ "$raw" =~ ^([[:space:]]*) ]] && indent=${#BASH_REMATCH[1]}
      if [[ "$raw" =~ ^[[:space:]]*-[[:space:]] ]]; then
        action_done "$file" "$action" "$action_line" "$action_image"
        action=""
      fi
      if [[ "$raw" =~ uses:[[:space:]]*docker/(setup-buildx-action|setup-qemu-action)@ ]]; then
        action="${BASH_REMATCH[1]}"
        action_line=$n
        action_image=0
      fi
      [[ -n "$action" && "$raw" =~ (image=|^[[:space:]]+image:) ]] && action_image=1
      if [[ "$raw" =~ ^[[:space:]]*(-[[:space:]]+)?image:[[:space:]]*[\"\']?([^\"\'[:space:]#][^\"\'#]*[^\"\'[:space:]#]|[^\"\'[:space:]#]) ]]; then
        image="${BASH_REMATCH[2]}"
        # shellcheck disable=SC2016
        if [[ "$image" == *'${{'* || "$image" == *'{{'* ]]; then
          if [[ "$raw" =~ default[[:space:]]+[^[:space:]]+[[:space:]]+\"([^\"]+)\" ]]; then
            check_ref "$file" "$n" "${BASH_REMATCH[1]}" "image: falls back to"
          fi
        else
          check_ref "$file" "$n" "$image" "image:"
        fi
      elif [[ "$raw" =~ ^[[:space:]]*[A-Za-z0-9_]*image:[[:space:]]*$ ]]; then
        key_indent=$indent
      fi
      if ((key_indent >= 0)); then
        if [[ -n "${raw//[[:space:]]/}" ]] && ((indent <= key_indent)) && [[ ! "$raw" =~ ^[[:space:]]*[A-Za-z0-9_]*image:[[:space:]]*$ ]]; then
          key_indent=-1
        elif [[ "$raw" =~ ^[[:space:]]*default:[[:space:]]*[\"\']?([^\"\'[:space:]#]+) ]]; then
          check_ref "$file" "$n" "${BASH_REMATCH[1]}" "the default image"
        fi
      fi
      if [[ "$raw" =~ (^|[[:space:]\"\'])image=([^[:space:]\"\',]+) ]]; then
        check_ref "$file" "$n" "${BASH_REMATCH[2]}" "image="
      fi
    fi
    [[ -z "$logical" ]] && start=$n
    if [[ "$raw" == *\\ ]]; then
      logical+="${raw%\\} "
      continue
    fi
    logical+="$raw"
    check_command "$file" "$start" "$logical"
    logical=""
  done <"$file"
  [[ -n "$logical" ]] && check_command "$file" "$start" "$logical"
  action_done "$file" "$action" "$action_line" "$action_image"
  return 0
}

# action_done FILE ACTION LINE NAMED: refuse a setup step that names no image.
action_done() {
  case "$2" in
    setup-buildx-action)
      (($4)) || refuse "$1" "$3" "docker/setup-buildx-action pulls moby/buildkit from docker.io; give it driver-opts: image=${MIRROR}/public.ecr.aws/vend/moby/buildkit@sha256:<digest>"
      ;;
    setup-qemu-action)
      (($4)) || refuse "$1" "$3" "docker/setup-qemu-action pulls tonistiigi/binfmt from docker.io; give it image: ${MIRROR}/<registry>/<path>@sha256:<digest>, or drop it where no other platform is built"
      ;;
  esac
}

check_rust() {
  local file="$1" n=0 line
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*// ]] && continue
    if [[ "$line" =~ const[[:space:]]+([A-Z0-9_]*IMAGE):[[:space:]]*\&(\'static[[:space:]]+)?str[[:space:]]*=[[:space:]]*\"([^\"]*)\" ]]; then
      check_ref "$file" "$n" "${BASH_REMATCH[3]}" "const ${BASH_REMATCH[1]} ="
    fi
  done <"$file"
}

check_dockerfile() {
  local file="$1" n=0 line keyword name value image i
  local -a word
  local -A args=() stages=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    read -r -a word <<<"$line"
    [[ ${#word[@]} -ge 2 ]] || continue
    keyword="${word[0]^^}"
    if [[ "$keyword" == ARG ]]; then
      name="${word[1]%%=*}"
      args[$name]=1
      if [[ "${word[1]}" == *=* && ("${name^^}" == *IMAGE* || "${name^^}" == *BASE*) ]]; then
        value="${word[1]#*=}"
        check_ref "$file" "$n" "${value//\"/}" "ARG $name defaults to"
      fi
    elif [[ "$keyword" == FROM ]]; then
      i=1
      while [[ "${word[$i]:-}" == --* ]]; do i=$((i + 1)); done
      image="${word[$i]:-}"
      if [[ "${word[$((i + 1))]:-}" =~ ^[Aa][Ss]$ && -n "${word[$((i + 2))]:-}" ]]; then
        stages[${word[$((i + 2))],,}]=1
      fi
      [[ "$image" == scratch || -n "${stages[${image,,}]:-}" ]] && continue
      if [[ "$image" =~ ^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$ ]]; then
        [[ -n "${args[${BASH_REMATCH[1]}]:-}" ]] ||
          refuse "$file" "$n" "FROM $image names an ARG this file does not declare"
        continue
      fi
      check_ref "$file" "$n" "$image" "FROM"
    fi
  done <"$file"
}

files=("$@")
if ((${#files[@]} == 0)); then
  root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
  cd "$root"
  while IFS= read -r -d '' f; do
    files+=("${f#./}")
  done < <(find . \( -path ./target -o -path ./worktrees -o -path ./.git -o -path '*/node_modules' -o -path ./scripts/ci/tests -o -path '*/tests/ci' \) -prune -o \
    -type f \( -name 'Dockerfile*' -o -name 'Containerfile*' \) -print0 | sort -z)
  if [[ -d .github/workflows ]]; then
    while IFS= read -r -d '' f; do
      files+=("${f#./}")
    done < <(find .github/workflows -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z)
  fi
  if [[ -d cli/templates ]]; then
    while IFS= read -r -d '' f; do
      files+=("${f#./}")
    done < <(find cli/templates -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z)
  else
    for f in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do
      [[ -f "$f" ]] && files+=("$f")
    done
    if [[ -d scripts || -d .github ]]; then
      while IFS= read -r -d '' f; do
        files+=("${f#./}")
      done < <(find scripts .github -type d -name tests -prune -o -type f -name '*.sh' ! -name 'base-images.sh' -print0 2>/dev/null | sort -z)
    fi
  fi
  for dir in orchestrator cli; do
    [[ -d "$dir" ]] || continue
    while IFS= read -r -d '' f; do
      files+=("${f#./}")
    done < <(find "$dir" -path '*/target' -prune -o -type f -name '*.rs' -print0 | sort -z)
  done
fi

for f in "${files[@]}"; do
  case "$f" in
    *.yml | *.yaml) check_lines "$f" 1 ;;
    *.rs) check_rust "$f" ;;
    *.sh) check_lines "$f" 0 ;;
    *) check_dockerfile "$f" ;;
  esac
done

exit "$refused"
