# Builds and runs HkdfGuard's unit tests on Linux.
#
# Build: docker build -t hkdfguard-tests .
# Run:   docker run --rm hkdfguard-tests
#
# The image has no native HkdfGuard library, TPM or policy, so every native integration test
# reports itself skipped, with the reason; run those on a provisioned host (see the README's
# Testing section). Everything else, including the native runtime's tests against a fake library,
# runs here.
FROM mcr.microsoft.com/dotnet/sdk:10.0

WORKDIR /src
COPY . .

# Locked: the restore must match the committed packages.lock.json files exactly.
RUN dotnet restore HkdfGuard.sln --locked-mode
RUN dotnet build HkdfGuard.sln --configuration Release --no-restore

ENTRYPOINT ["dotnet", "test", "HkdfGuard.sln", "--configuration", "Release", "--no-build"]
