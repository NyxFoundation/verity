#!/bin/sh
# Generate consensus-specs reference tests for the PQ fork, from the pinned commit.
#
# Usage: tools/pq-orbit/reftests.sh WORK_DIR [PYTEST_FILTER]
#
# Clones ethereum/consensus-specs at the commit in consensus-specs.rev into
# WORK_DIR/consensus-specs and runs its own generator for the `minimal` and `mainnet`
# presets. The vectors land in WORK_DIR/consensus-specs/reftests; point VERITY_PQ_REFTESTS
# at that directory.
#
# PYTEST_FILTER is a pytest `-k` expression. The default generates the ssz_static vectors
# only, which takes about a minute per preset. Pass `all` for every runner of the fork at the
# `minimal` preset (about half an hour) plus ssz_static at `mainnet`; every runner at
# `mainnet` would take hours and is not generated.
#
# The generator runs the specification's own test suite, and at the pinned commit four of
# its tests fail (phase0 fast_confirmation), so an `all` run ends with a failing exit status
# after writing every other vector. That status is printed and not passed on; a run that
# wrote no vectors at all still fails.
#
# Needs git, make and uv (https://docs.astral.sh/uv/) at the version consensus-specs asks for.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
rev=$(cat "$here/consensus-specs.rev")
work=${1:?usage: reftests.sh WORK_DIR [PYTEST_FILTER]}
filter=${2:-test_ssz_static}
specs=$work/consensus-specs

if [ "$(git -C "$specs" rev-parse HEAD 2>/dev/null || true)" != "$rev" ]; then
    rm -rf "$specs"
    git init -q "$specs"
    git -C "$specs" fetch -q --depth 1 https://github.com/ethereum/consensus-specs "$rev"
    git -C "$specs" checkout -q FETCH_HEAD
fi

cd "$specs"
if [ "$filter" = all ]; then
    status=0
    make test reftests=true fork=pq preset=minimal || status=$?
    if [ "$status" -ne 0 ]; then
        echo "reference tests: the generator's own suite exited with $status (see above)" >&2
    fi
    test -d reftests/minimal/pq/operations
    make test reftests=true fork=pq preset=mainnet k=test_ssz_static
else
    for preset in minimal mainnet; do
        make test reftests=true fork=pq preset="$preset" k="$filter"
    done
fi
echo "reference tests: $specs/reftests"
