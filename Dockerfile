# Builds and runs HkdfGuard's unit tests on Linux.
#
# Build: docker build -t hkdfguard-tests .
# Run:   docker run --rm hkdfguard-tests
#
# The image has no native HkdfGuard library, TPM or policy, so every native integration test
# reports itself skipped, with the reason; run those on a provisioned host (see the README's
# Testing section). Everything else, including the native runtime's tests against a fake library,
# runs here.
#
# The base image is pinned by digest (the multi-platform index for sdk:10.0), so a rebuild uses
# exactly the SDK this was last checked with. To move to a newer one, take the digest from
# "docker buildx imagetools inspect mcr.microsoft.com/dotnet/sdk:10.0" and replace it here.
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:75e4e163eab3277548a21815b44d3ac4aef3ecfd86150ab7543ba9074555dc2e

# Built and run as the image's unprivileged "app" user, not root: the tests need no privilege, and
# the file-trust tests then check folders as an ordinary service account would see them. /src is
# made and owned by app so the build can write its output there.
USER app
WORKDIR /src
# Only what .dockerignore allows: the solution, its sources and tests, and the build settings.
COPY --chown=app:app . .

# Locked: the restore must match the committed packages.lock.json files exactly.
RUN dotnet restore HkdfGuard.sln --locked-mode
RUN dotnet build HkdfGuard.sln --configuration Release --no-restore

ENTRYPOINT ["dotnet", "test", "HkdfGuard.sln", "--configuration", "Release", "--no-build"]
