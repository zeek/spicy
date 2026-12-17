#!/bin/sh
# Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

set -eu

build_dir=$1
version=$(cat VERSION)

case "$2" in
    checkout) commit=$(git rev-parse HEAD) ;;
    tarball) commit=$(cat GIT_COMMIT) ;;
    *) exit 1 ;;
esac

short_commit=$(printf '%s\n' "$commit" | cut -c1-12)
long_version="$version ($short_commit)"
header="$build_dir/include/hilti/rt/autogen/version.h"
grep -Fx "#define HILTI_VERSION_STRING_SHORT \"$version\"" "$header"
grep -Fx "#define HILTI_VERSION_STRING_LONG \"$long_version\"" "$header"
