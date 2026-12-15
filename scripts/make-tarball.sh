#!/bin/sh

# Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

set -e

release_tag=
case $# in
    0) ;;
    2)
        if [ "$1" = "--release-tag" ]; then
            case "$2" in v[0-9]*) release_tag=$2 ;; esac
        fi
        ;;
esac
if [ "$#" -ne 0 ] && [ -z "$release_tag" ]; then
    echo "usage: $0 [--release-tag vMAJOR.MINOR.PATCH]" >&2
    exit 1
fi

cd "$(git rev-parse --show-toplevel)" || exit 1
head=$(git rev-parse HEAD)
# Use the version from the commit being archived, not the working tree.
version=$(git show "${head}:VERSION")
if [ -n "$release_tag" ]; then
    if ! tagged_commit=$(git rev-parse --verify --quiet "refs/tags/${release_tag}^{commit}") ||
        [ "$tagged_commit" != "$head" ]; then
        echo "Release tag '${release_tag}' does not point to HEAD" >&2
        exit 1
    fi
    if [ "$release_tag" != "v${version}" ]; then
        echo "Release tag '${release_tag}' does not match VERSION '${version}'" >&2
        exit 1
    fi
fi

TARBALL="${PWD}/spicy.tar"

# Create archive for the main repo.
rm -f "$TARBALL"
git archive -o "${TARBALL}" "$head"

# Add all submodules to archive.
# shellcheck disable=SC2016
git submodule foreach --quiet 'cd $toplevel && tar rf '"${TARBALL}"' $sm_path'

# Introduce a versioned top-level directory and compress the tarball.
SCRATCH=$(mktemp -d)
mkdir "${SCRATCH}/spicy-${version}"
(
    cd "${SCRATCH}/spicy-${version}" &&
        tar xf "${TARBALL}" &&
        printf '%s\n' "$head" >GIT_COMMIT &&
        rm -f "${TARBALL}" &&
        cd .. &&
        tar czf "${TARBALL}.gz" "spicy-${version}"
)
rm -rf "${SCRATCH}"
