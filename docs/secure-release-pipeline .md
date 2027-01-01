# Secure GitHub Actions Release Pipeline
## Implementation Specification

## 1. Objective

Redesign the existing GitHub Actions release pipelines to implement a secure, auditable, and automated software release process.

The solution must:

1. Use an approved release pull request to initiate release preparation.
2. Require successful CI validation before release authorization.
3. Prevent arbitrary Git tag pushes from initiating package publishing.
4. Restrict release tag creation to authorized automation.
5. Use immutable semantic version tags.
6. Build and validate release artifacts before publication.
7. Publish the exact artifacts that passed validation.
8. Use OIDC-based trusted publishing wherever supported.
9. Minimize workflow permissions and eliminate unnecessary long-lived credentials.
10. Provide complete release traceability, including source commit, artifact hashes, approvals, and publishing results.

**Primary security principle:**

Release authorization, artifact creation, and artifact publication must be independently controlled and verifiable.

---

## 2. Scope

### In Scope

- GitHub Actions workflows
- Branch protection and repository rulesets
- Release pull requests
- Semantic version validation
- Signed Git tags
- Artifact creation and verification
- Release authorization
- GitHub Releases
- NuGet publishing
- PyPI publishing
- npm publishing
- OIDC authentication
- Artifact attestations
- Release audit records
- Failure handling and recovery

### Out of Scope

- Changing application functionality
- Replacing existing package managers
- Modifying package APIs
- Automatically incrementing versions without review
- Automatically deploying releases to production infrastructure
- Introducing permanent publishing credentials

---

# 3. Required Release Architecture

Implement the following release sequence.

## Phase 1: Development and CI

**Trigger:** Pull request or push to `main`.

Required operations:

1. Check out the source.
2. Restore dependencies.
3. Compile the project.
4. Execute existing unit tests.
5. Execute integration tests where available.
6. Run existing security and dependency scans.
7. Validate package metadata.
8. Report required status checks.

CI must not have access to publishing credentials.

CI must use read-only repository permissions unless an individual operation explicitly requires additional permissions.

## Phase 2: Release Pull Request

**Trigger:** A pull request proposing a release.

A release PR must:

- Specify the release version.
- Update package version metadata.
- Update the changelog where applicable.
- Pass required CI checks.
- Receive approval from authorized maintainers.

Use semantic versioning:

```text
vMAJOR.MINOR.PATCH
```

Examples:

```text
v1.0.0
v1.2.3
v2.0.0
```

Prerelease versions may be supported if the repository already uses them.

The implementation must detect the repository's existing versioning conventions rather than introduce conflicting conventions.

## Phase 3: Release Candidate Creation

**Trigger:** Merge of an approved release PR into `main`.

The release candidate workflow must:

1. Identify the exact merged commit SHA.
2. Confirm the commit is reachable from `main`.
3. Confirm the release version matches the committed metadata.
4. Confirm required CI checks succeeded for the exact commit.
5. Verify the version has not already been released.
6. Build all supported release artifacts.
7. Execute release-specific validation.
8. Generate cryptographic checksums.
9. Generate artifact attestations where supported.
10. Store artifacts and metadata for the publishing workflow.

A release candidate must be associated with an immutable commit SHA, not merely a mutable branch name.

## Phase 4: Release Authorization

Use a protected GitHub environment named:

```text
release-production
```

Configure the environment with:

- Required maintainer approval
- Prevention of self-approval
- Restricted deployment branches and tags
- Environment-specific credentials where necessary

The release must not proceed until authorization succeeds.

The workflow must verify that the approved release candidate still matches the artifact manifest and intended commit.

## Phase 5: Release Tag Creation

After authorization, create the version tag.

Required behavior:

- Use an annotated Git tag.
- Require a verifiable cryptographic signature.
- Bind the tag to the approved commit SHA.
- Reject an existing version tag.
- Never overwrite or force-push an existing version tag.
- Record the tag signer and target commit.

Do not assume that GitHub automatically signs tags created by GitHub Actions.

Implement an explicit signing mechanism using an approved release identity.

If signing cannot be performed securely using the available repository configuration, stop and report the missing prerequisite.

Do not introduce a long-lived private signing key into GitHub Actions secrets without an explicit security review.

---

# 4. GitHub Repository Protection Requirements

Configure or document the required repository rulesets.

## 4.1 Main Branch Protection

Protect:

```text
main
```

Required controls:

- Pull requests required
- Required status checks
- Required approving reviews
- Stale approval dismissal where appropriate
- Restricted force pushes
- Restricted branch deletion
- No routine administrator bypass

Use CODEOWNERS for security-sensitive files.

At minimum, protect:

```text
.github/workflows/**
.github/actions/**
.github/CODEOWNERS
```

Include release configuration, version-management scripts, and publishing scripts in the ownership rules.

## 4.2 Version Tag Protection

Protect:

```text
refs/tags/v*
```

Required controls:

- Restrict tag creation to authorized release automation.
- Prohibit tag updates.
- Prohibit tag deletion.
- Prevent unauthorized bypass.
- Enforce semantic version naming.
- Verify tag signatures in the release process.

If GitHub repository rulesets cannot enforce a particular requirement directly, implement an equivalent workflow validation and document the remaining enforcement limitation.

A workflow validation alone must not be presented as equivalent to server-side authorization.

---

# 5. Workflow Design

Create or modify the following workflows.

| Workflow | Purpose | Trigger |
|---|---|---|
| `ci.yml` | Validate source changes | PR and push |
| `release-candidate.yml` | Build release candidate | Release PR merged |
| `release-publish.yml` | Authorize and publish | Controlled workflow invocation |
| `release-verify.yml` | Verify published release | After publishing |

Existing workflows may be retained if they can be adapted securely.

Avoid duplicating existing build and test logic.

## 5.1 Release Candidate Workflow

The workflow must generate a release manifest.

Example:

```json
{
  "schema_version": 1,
  "version": "v1.2.3",
  "source": {
    "repository": "OWNER/REPOSITORY",
    "commit": "FULL_COMMIT_SHA",
    "branch": "main"
  },
  "artifacts": [
    {
      "name": "package.whl",
      "sha256": "FULL_SHA256_DIGEST"
    }
  ]
}
```

The actual manifest must contain every artifact intended for publication.

The implementation must validate manifest structure and reject malformed or incomplete manifests.

## 5.2 Release Publishing Workflow

The publishing workflow must:

1. Require authorization through the protected environment.
2. Resolve the approved release candidate.
3. Verify the source SHA and release version.
4. Download the release candidate artifacts.
5. Verify every artifact digest.
6. Verify available attestations.
7. Confirm no conflicting release exists.
8. Create the signed release tag.
9. Publish the validated artifacts.
10. Create or finalize the GitHub Release.
11. Record publishing results.

The publishing workflow must not rebuild packages.

If an artifact is missing or fails verification, publishing must stop.

## 5.3 Workflow Isolation

Separate unprivileged build operations from privileged publishing operations.

Requirements:

- Do not execute untrusted PR code with publishing credentials.
- Do not expose publishing credentials to build jobs.
- Do not use `pull_request_target` to execute untrusted PR code.
- Do not trust artifact names or workflow inputs without validation.
- Do not allow arbitrary workflow runs to select publishing artifacts.
- Pin third-party GitHub Actions to immutable commit SHAs.
- Use least-privilege permissions at the workflow and job levels.

The release publisher must verify the identity, repository, commit SHA, and successful conclusion of the workflow that produced the artifacts.

---

# 6. Package Publishing

Preserve the existing package ecosystems.

## 6.1 PyPI

Use PyPI trusted publishing through GitHub Actions OIDC.

Requirements:

- Avoid long-lived PyPI API tokens.
- Use a dedicated publishing job.
- Restrict publishing through the protected environment.
- Publish only validated wheel and source distribution artifacts.
- Reject attempts to republish an existing version.

## 6.2 npm

Use npm trusted publishing where supported.

Requirements:

- Avoid long-lived npm access tokens.
- Publish the previously validated package artifact.
- Validate package name and version.
- Ensure the package metadata matches the release manifest.
- Preserve existing npm organization and package settings.

## 6.3 NuGet

Use the most secure supported authentication mechanism for the configured NuGet registry.

Requirements:

- Determine whether the current publishing destination supports workload identity federation or another short-lived authentication mechanism.
- Prefer short-lived credentials where supported.
- Do not assume NuGet.org supports the same OIDC trusted-publishing model as PyPI or npm.
- If an API key remains necessary, restrict and rotate it.
- Use a dedicated publishing job.
- Publish only validated `.nupkg` artifacts.
- Preserve existing package signing requirements.

Do not silently replace a working publishing mechanism with an unsupported authentication flow.

---

# 7. Artifact Integrity and Provenance

Each release must contain sufficient information to establish:

- Which source commit produced the artifacts.
- Which workflow produced them.
- Which release version they represent.
- Whether validation succeeded.
- Whether publication was authorized.
- Which artifact hashes were published.

Generate SHA-256 digests for all distributable artifacts.

Where supported, generate GitHub artifact attestations.

The publisher must verify the release manifest and artifact digests before publishing.

Attestations should be verified against the expected repository, workflow identity, and source commit.

Do not rely solely on a checksum stored alongside an artifact if both can be replaced by the same untrusted actor.

---

# 8. Security Controls

Implement the following controls.

| Control | Requirement |
|---|---|
| Release authorization | Protected environment approval |
| Source integrity | Exact commit SHA verification |
| Tag integrity | Signed, immutable version tags |
| Artifact integrity | SHA-256 and attestations |
| Publishing authentication | OIDC where supported |
| Credential isolation | Separate privileged publishing jobs |
| Workflow integrity | SHA-pinned actions |
| Version integrity | Semantic version validation |
| Duplicate prevention | Reject existing release versions |
| Auditability | Persist release manifest and results |
| Concurrency | Serialize conflicting release operations |
| Failure behavior | Fail closed on verification errors |

## 8.1 Concurrency

Prevent simultaneous publication of the same version.

Use GitHub Actions concurrency controls and explicit duplicate-version checks.

Concurrency controls must not be treated as a replacement for checking the remote package registries.

## 8.2 Secrets

Requirements:

- Never print credentials in logs.
- Never include credentials in release artifacts.
- Never expose credentials to PR workflows.
- Avoid persistent credentials where possible.
- Use narrowly scoped credentials when unavoidable.
- Never pass publishing credentials to arbitrary shell scripts obtained from untrusted sources.

---

# 9. Failure Handling

Implement explicit handling for the following conditions.

| Failure | Required Behavior |
|---|---|
| Invalid semantic version | Reject release |
| CI failure | Reject release |
| Missing approval | Block publishing |
| Unauthorized tag | Reject release |
| Existing version tag | Reject release |
| Tag signature failure | Reject release |
| Artifact hash mismatch | Stop publishing |
| Attestation failure | Stop publishing |
| Missing artifact | Stop publishing |
| Package registry failure | Record partial release state |
| Duplicate package version | Stop affected publication |
| Workflow rerun | Verify prior publishing state |

## 9.1 Partial Publication

Publishing to multiple registries is not an atomic operation.

The implementation must not assume that successful publication to PyPI can be rolled back if npm publishing subsequently fails.

Implement a release status record containing the result of each registry publication.

Recovery must:

1. Identify already-published artifacts.
2. Verify their digests and versions.
3. Avoid republishing completed artifacts.
4. Resume only incomplete publication steps.
5. Require authorization for recovery when appropriate.

Never silently substitute newly built artifacts during recovery.

---

# 10. Audit Requirements

Each release must produce a machine-readable audit record.

Example:

```json
{
  "release_version": "v1.2.3",
  "source_commit": "FULL_COMMIT_SHA",
  "release_candidate_run": 123456,
  "publishing_run": 123457,
  "tag": "v1.2.3",
  "tag_signature_verified": true,
  "artifact_verification": "passed",
  "publishing": {
    "pypi": "success",
    "npm": "success",
    "nuget": "success"
  },
  "status": "complete"
}
```

The record must reflect actual verified results.

Do not populate audit fields with assumed success values.

Store release records in an auditable location associated with the GitHub Release or another approved durable storage mechanism.

---

# 11. Implementation Instructions for Copilot

Before modifying code, inspect the repository.

Identify:

1. Existing GitHub Actions workflows.
2. Current tag-based release triggers.
3. Existing package publishing mechanisms.
4. Existing version files.
5. Existing release scripts.
6. Existing signing mechanisms.
7. Existing artifact generation.
8. Current workflow permissions.
9. Existing trusted publishing configuration.
10. Current security controls.

Then implement the architecture described above.

## Implementation Rules

- Prefer modifying existing workflows over introducing unnecessary duplication.
- Preserve existing build commands and supported platforms.
- Preserve existing package names and registry destinations.
- Do not remove tests or security scans.
- Do not weaken existing signing requirements.
- Do not introduce unnecessary dependencies.
- Do not introduce permanent credentials.
- Do not automatically change repository rulesets without explicit administrative authorization.
- Document settings that require GitHub organization or repository administrator configuration.

## Deliverables

Produce:

1. Updated GitHub Actions workflow files.
2. Required release validation scripts.
3. Release manifest generation and verification.
4. Updated version-management logic.
5. Repository ruleset configuration instructions.
6. Protected environment configuration instructions.
7. Trusted publishing configuration instructions.
8. Release recovery documentation.
9. Security considerations and remaining risks.
10. Tests for release validation logic.

---

# 12. Acceptance Criteria

The implementation is complete only when the following scenarios have been validated.

## Authorized Release

- An approved release PR merges into `main`.
- CI validation succeeds.
- A release candidate is generated.
- Release approval is required.
- Artifacts are verified.
- A signed version tag is created.
- Packages are published.
- Audit records are generated.

## Unauthorized Tag

- A developer attempts to push `v1.2.3` directly.
- Repository rules prevent unauthorized tag creation.
- No package publishing occurs.

## Modified Artifact

- An artifact is modified after validation.
- Digest or attestation verification fails.
- Publishing is blocked.

## Duplicate Release

- A previously published version is requested.
- The workflow detects the existing release.
- No duplicate publication occurs.

## Failed Publishing

- One registry succeeds and another fails.
- The workflow records the partial state.
- Recovery does not rebuild or replace previously published artifacts.

## Unauthorized Workflow Execution

- A user triggers an unrelated workflow.
- The workflow cannot access publishing credentials.
- The workflow cannot publish release artifacts.

## Invalid Source Commit

- A release candidate references a commit that does not satisfy the release policy.
- Authorization or publishing is rejected.

---

# 13. Required Final Report

After implementation, provide a report containing:

```text
SECURE RELEASE PIPELINE IMPLEMENTATION

1. Existing release architecture
2. Changes implemented
3. Workflows created or modified
4. Release authorization mechanism
5. Tag signing implementation
6. Artifact integrity controls
7. Package publishing authentication
8. Repository settings requiring configuration
9. Security tests performed
10. Remaining risks or limitations
11. Manual setup steps
12. Release execution instructions
13. Recovery procedures
```

Clearly distinguish between:

- Implemented and tested controls
- Implemented but untested controls
- Controls requiring GitHub administrator configuration
- Controls requiring package registry configuration
- Controls that cannot be implemented with current repository permissions

Do not report the release pipeline as secure or complete if required authorization, signing, or artifact verification controls are missing.

---

# 14. Implementation Strategy

Implement the changes in two stages.

## Stage 1: Security Foundation

1. Protect `main` and version tags.
2. Remove direct tag-triggered publishing.
3. Implement release PR validation.
4. Establish approval-gated publishing.
5. Isolate publishing credentials.
6. Verify release versions and commit SHAs.

## Stage 2: Supply-Chain Hardening

1. Implement build-once/publish-once architecture.
2. Implement signed release tags.
3. Generate artifact attestations.
4. Verify artifact provenance.
5. Implement cross-registry release auditing.
6. Implement safe recovery from partial publication.

Do not remove existing security controls during migration.

---

# 15. Final Implementation Directive

Implement this specification against the existing repository.

Inspect the current implementation before making changes.

Preserve working build and publishing functionality while improving release authorization, artifact integrity, credential isolation, and auditability.

Do not introduce security regressions.

Do not silently omit requirements that cannot be implemented.

If repository configuration, credentials, signing infrastructure, or GitHub administrative permissions are required, document the exact prerequisites.

Provide a complete implementation report and identify any remaining security gaps.