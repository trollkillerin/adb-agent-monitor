<!-- SPDX-FileCopyrightText: 2026 trollkillerin
     SPDX-License-Identifier: GPL-3.0-only -->

# Releasing ADB Agent Monitor

No release is published without the repository owner's explicit
approval for that specific release. The release workflow is manual
only (`workflow_dispatch`); it never runs on push, pull request, or
tag, and it refuses to run from any branch other than `main`.

## Before the first release

Repository settings cannot be configured from inside the repository,
so the owner must set these once in the GitHub UI:

1. Make the repository public only after the owner approves it.
2. Enable private vulnerability reporting: **Settings -> Security ->
   Private vulnerability reporting**. `SECURITY.md`, `SUPPORT.md`,
   `CONTRIBUTING.md`, and the issue-template contact link all point at
   <https://github.com/trollkillerin/adb-agent-monitor/security/advisories/new>,
   which only accepts reports once this is on.
3. Create a protected GitHub environment named `release`
   (**Settings -> Environments -> release**) with:
   - **Required reviewers**: the repository owner, so every release
     job waits for explicit approval before it can access the signing
     secrets or publish anything. (A solo maintainer cannot require a
     second person; the typed `RELEASE` confirmation in the workflow
     is the other half of the gate.)
   - **Deployment branches**: selected branches only, limited to
     `main`, so the environment cannot be used from a side branch.
   The workflow also checks `github.ref` itself, but the environment
   policy is what protects the secrets.
4. Create the labels the issue templates apply, if they do not exist
   yet: `bug`, `enhancement`, and `translation`
   (**Issues -> Labels**). A template label that does not exist is
   silently not applied.
5. Create a dedicated release signing keystore outside version control.
   Back it up securely. Losing it means future APKs cannot be signed as
   updates to earlier releases.
6. Configure these secrets in the `release` environment (not as plain
   repository secrets, so the environment protection above covers
   them):

   | Secret | Value |
   | --- | --- |
   | `RELEASE_KEYSTORE_BASE64` | Base64 encoding of the release keystore file |
   | `RELEASE_KEYSTORE_PASSWORD` | Keystore password |
   | `RELEASE_KEY_ALIAS` | Signing key alias |
   | `RELEASE_KEY_PASSWORD` | Signing key password |

   Never commit the keystore, its Base64 form, or any password.
   Passwords reach `apksigner` through the environment only, never as
   command-line arguments. Note that a PKCS12 keystore uses one
   password for both the store and the key, so the two password
   secrets then hold the same value.
7. Protect `main` with a ruleset or branch protection requiring pull
   requests and passing CI before merge.

## Tag rules

The workflow enforces these before building anything
(`tools/validate_release_tag.py`):

- The tag is exactly `vX.Y.Z` (no prefix, suffix, or leading zeros).
- `X.Y.Z` equals `android:versionName` in
  `app/src/main/AndroidManifest.xml`.
- If the tag already exists, it must point at the dispatched commit
  (HEAD of `main`). A tag pointing anywhere else fails the run; the
  workflow never moves or reuses it. If a version was tagged on an
  older commit, bump the version instead of retagging.
- If the tag does not exist yet, the publish job creates it at the
  dispatched commit through the GitHub API
  (`POST repos/{owner}/{repo}/git/refs` with
  `ref=refs/tags/vX.Y.Z` and `sha` set to the dispatched commit).
  It never passes a target to `gh release create`: there is no
  `--target` anywhere in the workflow, so release creation itself
  cannot create or move a tag.
- If a release already exists for the tag, the workflow refuses to
  overwrite it.
- These are re-checked in the publish job immediately before
  creation, not only at dispatch: the tag is pinned to the
  dispatched commit through the API first (created only if absent;
  an existing tag, peeled if annotated, must already point at that
  commit), release absence is re-checked after pinning, and only
  then is the release created with `gh release create --verify-tag`,
  which requires the tag to already exist and therefore cannot
  redirect the publication to a different commit. A tag or release
  created or moved while the build ran therefore cannot redirect
  the publication; the publish job refuses instead.

## Publishing a release

1. Update the version in `app/src/main/AndroidManifest.xml` and
   finalize the `CHANGELOG.md` entry for the new version: move the
   relevant Unreleased entries into it and remove any "pending / not
   yet released" marker. Do not dispatch a release while its
   changelog entry is still marked pending.
2. Merge the release change through a pull request with CI passing.
3. Open **Actions -> Release -> Run workflow**, from `main`.
4. Enter the tag, for example `v1.0.0`. It must satisfy the tag rules
   above.
5. Leave **Publish immediately** off to create a draft first, unless the
   owner explicitly approved immediate publication.
6. Type `RELEASE` in the owner-approval confirmation field, then
   approve the `release` environment deployment when GitHub asks.
7. If any signing secret is missing, the workflow fails before building
   or publishing anything. It never falls back to a debug signature.
   Only the build job references the `release` environment and
   receives the signing secrets; the validate job runs all checks
   read-only with no environment, and the publish job holds only
   `contents:write` (no environment, no signing secrets) and
   publishes the exact artifact the build job produced, after
   re-verifying its digests.
8. Review the draft release, APK, checksum, SBOM, and notes before
   publishing the draft.

## What the workflow produces

- `adb-agent-monitor-release.apk`, signed with the owner's release key.
- `adb-agent-monitor-release.apk.sha256`, containing the SHA-256 of the
  APK.
- `adb-agent-monitor.spdx.json`, an SPDX 2.3 software bill of
  materials (the app bundles no third-party runtime libraries; the
  SBOM says so, lists the Apache-2.0 Material Symbols gear shipped
  inside the APK with its source SHA-256, lists the pinned build
  toolchain including the checksum-pinned command-line tools and
  Python, and analyzes the APK itself: `filesAnalyzed` with a
  package verification code and SHA-1/SHA-256 checksums for every
  entry. The SBOM (only the SBOM, not the APK) is stamped with
  `SOURCE_DATE_EPOCH` from the released commit, and the generator
  refuses to run without it or for an APK
  whose bundled Apache-2.0 license text
  (`assets/licenses/Apache-2.0.txt`) is missing or altered).
- Release notes generated by `tools/release_notes.py`, always carrying
  the APK SHA-256 and the signing-certificate SHA-256, embedding the
  version's `CHANGELOG.md` entry (a missing, empty or still-pending
  entry fails the workflow instead of publishing undocumented
  notes), and restating the requirements.
  Generated notes (`--generate-notes`) are deliberately not used,
  because they would not carry the digests.

Before publishing, the workflow runs the hygiene, string, client, and
tooling checks, builds the signed APK twice, and refuses to publish
if the two builds differ. APK zip timestamps are pinned to the fixed
epoch `315532800` (1980-01-01T00:00:00Z) by `tools/build-common.sh`
and `tools/normalize_zip.py` — deliberately not to the released
commit or tag time, and not to any ambient `SOURCE_DATE_EPOCH`
(the build overrides that variable for the APK; the workflow's
`SOURCE_DATE_EPOCH` pin stamps only the SBOM). A release APK is
therefore byte-identical whether it was built before the final
release commit/tag existed or rebuilt afterwards from that tag,
given the same source, pinned toolchain, and signing key. When the
repository is public, it
also publishes build-provenance and SBOM attestations for the APK
(artifact attestations are not available to private repositories on
every plan, so those steps are skipped while the repository is
private). The decoded keystore is removed from the runner at the end,
success or failure.

All actions are pinned to full commit SHAs on a pinned `ubuntu-24.04`
runner label (GitHub does not let a workflow pin the exact runner
image version, and the JDK/Python patch levels float within the
pinned major/minor; both workflows print the exact toolchain
versions they used, and the build refuses a JDK/Python outside the
pins), checkout credentials are not persisted, and Dependabot
proposes pin updates weekly after a short cooldown. sdkmanager is
not the runner image's floating copy: `tools/setup-android-sdk.sh`
downloads the command-line tools archive pinned by build number,
verifies its SHA-256 before running anything from it, and installs
exactly the pinned platform/build-tools/NDK into a fresh SDK root.

## Verifying a downloaded APK

Check the checksum:

```bash
sha256sum -c adb-agent-monitor-release.apk.sha256
```

Verify the signature with Android SDK build-tools:

```bash
apksigner verify --verbose --print-certs adb-agent-monitor-release.apk
```

Compare the signing certificate digest with the digest published in the
release notes. Do not install an APK whose checksum or certificate does
not match.

To rebuild the release APK from its tag and compare SHA-256, check out
the tag, use the documented pinned toolchain (platform 35,
build-tools 35.0.0, NDK 27.2.12479018, JDK 17, Python 3.12) and the
same release signing
key, and run `tools/build-release.sh`. No epoch needs to be set:
APK timestamps use the fixed epoch `315532800` regardless of the
tag/commit time or any ambient `SOURCE_DATE_EPOCH`, so the rebuild
must produce the published SHA-256. A different signing key (for
example the debug key) or a different toolchain legitimately
produces a different APK.

When the repository is public, also verify the build provenance:

```bash
gh attestation verify adb-agent-monitor-release.apk \
  --repo trollkillerin/adb-agent-monitor
```
