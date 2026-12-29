#!/usr/bin/env bash
#
# Runs HkdfGuard.CryptoProvider.PipelineAgent's tests with its end-to-end ones (RealToolTests) against the
# real tools: builds hkdfguard-pipeline and a test build of hkdfguard from a checkout of
# hkdfguard-native-linux, then has PipelineAgent drive the one and the other decrypt what it made. Linux
# only. Needs the .NET SDK global.json pins, and the Rust toolchain the checkout's rust-toolchain.toml does.
#
# dotnet test alone reports RealToolTests as skipped, having no tools to run. Here a skipped one is a
# failure.
#
# Usage:
#   scripts/check-pipeline-agent.sh [NATIVE_CHECKOUT]     # default: ../hkdfguard-native-linux
#
# Environment:
#   HKDFGUARD_TEST_TMPDIR  where the tests make their folders: one that only this user or root can
#                          change, all the way up, and so not beneath /tmp. Default: ~/.cache.

set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $# -le 1 ]] || die "usage: scripts/check-pipeline-agent.sh [NATIVE_CHECKOUT]"
[[ "$(uname -s)" == Linux ]] || die "hkdfguard-pipeline runs on Linux only"

repository="$(cd "$(dirname "$0")/.." && pwd)"
native="${1:-${repository}/../hkdfguard-native-linux}"
[[ -f "${native}/pipeline/Cargo.toml" ]] || die "${native} is not a checkout of hkdfguard-native-linux with the pipeline package"
native="$(cd "${native}" && pwd)"

echo "==> building the native tools from ${native}"
(
    # From the checkout, so that rustup reads its rust-toolchain.toml. In the target folders its own
    # scripts/pipeline-e2e.sh uses. Each package alone: built together, they would share features.
    cd "${native}"
    RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths cargo build --locked -p hkdfguard --bin hkdfguard
    CARGO_TARGET_DIR=target/pipeline cargo build --locked -p hkdfguard-pipeline
)
export HKDFGUARD_TEST_PIPELINE_TOOL="${native}/target/pipeline/debug/hkdfguard-pipeline"
export HKDFGUARD_TEST_PIPELINE_HOST_TOOL="${native}/target/test-paths/debug/hkdfguard"

echo "==> testing"
cd "${repository}"
project=test/HkdfGuard.CryptoProvider.PipelineAgent.Test
dotnet restore "${project}" --locked-mode
dotnet build "${project}" --configuration Release --no-restore -nologo
output="$(mktemp)"
trap 'rm -f "${output}"' EXIT
DOTNET_CLI_UI_LANGUAGE=en dotnet test "${project}" --configuration Release --no-build -nologo \
    --logger "console;verbosity=normal" | tee "${output}"
# dotnet test succeeds where a test was skipped, or none was found.
grep -Eq '^ *Passed .*\.RealToolTests\.' "${output}" || die "no end-to-end test ran"
! grep -Eq '^ *Skipped .*\.RealToolTests\.' "${output}" || die "an end-to-end test was skipped"

echo "==> the pipeline agent works with these tools"
