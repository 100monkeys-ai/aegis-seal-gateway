#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 100monkeys.ai
#
# No image is built on a base pulled from Docker Hub. An anonymous pull from
# docker.io is rate limited, and on 2026-12-16 it refused the runtime image's
# `FROM ubuntu:24.04` twice ("too many requests", then "unable to retrieve
# auth token"), so main's image was neither built nor deployed. Every base
# names its registry in full: public.ecr.aws/docker/library/<image> serves
# the Docker Official Images anonymously, with the same digests.
#
# A `FROM` names `scratch`, an earlier stage, an `${ARG}` this file declares,
# or an image whose first path component is a registry host (it holds a `.`
# or a `:`, or is `localhost`) other than docker.io. The default of every
# `ARG` whose name holds IMAGE or BASE is held to the same rule. A short name
# such as `ubuntu:24.04` resolves to docker.io and is refused.
#
# In:  the Dockerfiles to check as arguments; none checks every Dockerfile*
#      and Containerfile* under the current directory (target/, worktrees/,
#      node_modules/ and .git/ excluded).
# Out: one ::error:: line per refused reference, naming file and line; exit
#      1 if there is any, 0 otherwise.
set -euo pipefail

# Whether REF names a registry other than Docker Hub.
qualified() {
    local ref="$1" host
    [[ "$ref" == */* ]] || return 1
    host="${ref%%/*}"
    [[ "$host" == *.* || "$host" == *:* || "$host" == localhost ]] || return 1
    case "$host" in
        docker.io | index.docker.io | registry-1.docker.io | registry.hub.docker.com) return 1 ;;
    esac
    return 0
}

files=("$@")
if [[ ${#files[@]} -eq 0 ]]; then
    mapfile -t files < <(find . \( -path ./target -o -path ./worktrees -o -path ./.git -o -path '*/node_modules' \) -prune -o \
        -type f \( -name 'Dockerfile*' -o -name 'Containerfile*' \) -print | sort)
fi

refused=0
for file in "${files[@]}"; do
    declare -A args=() stages=()
    n=0
    while IFS= read -r line || [[ -n "$line" ]]; do
        n=$((n + 1))
        line="${line%$'\r'}"
        read -r -a word <<<"$line"
        [[ ${#word[@]} -ge 2 ]] || continue
        keyword="${word[0]^^}"
        if [[ "$keyword" == ARG ]]; then
            name="${word[1]%%=*}"
            args[$name]=1
            if [[ "${word[1]}" == *=* && ( "${name^^}" == *IMAGE* || "${name^^}" == *BASE* ) ]]; then
                value="${word[1]#*=}"
                value="${value//\"/}"
                if ! qualified "$value"; then
                    echo "::error file=$file,line=$n::ARG $name defaults to '$value', which is not a fully qualified image off docker.io"
                    refused=1
                fi
            fi
        elif [[ "$keyword" == FROM ]]; then
            i=1
            while [[ "${word[$i]:-}" == --* ]]; do i=$((i + 1)); done
            image="${word[$i]:-}"
            if [[ "${word[$((i + 1))]:-}" =~ ^[Aa][Ss]$ && -n "${word[$((i + 2))]:-}" ]]; then
                stages[${word[$((i + 2))],,}]=1
            fi
            if [[ "$image" == scratch || -n "${stages[${image,,}]:-}" ]]; then
                continue
            fi
            if [[ "$image" =~ ^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$ ]]; then
                if [[ -z "${args[${BASH_REMATCH[1]}]:-}" ]]; then
                    echo "::error file=$file,line=$n::FROM $image names an ARG this file does not declare"
                    refused=1
                fi
                continue
            fi
            if ! qualified "$image"; then
                echo "::error file=$file,line=$n::FROM $image is not a fully qualified image off docker.io; name its registry, e.g. public.ecr.aws/docker/library/$image"
                refused=1
            fi
        fi
    done <"$file"
    unset args stages
done

exit "$refused"
