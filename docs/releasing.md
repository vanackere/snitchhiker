# Releasing

## How a release happens

0. Before it, check the upgrade from the newest release: `mise run e2e:upgrade vX.Y.Z` (that release's tag) installs
   it in the node VM with rules and history, then this tree's package over it, and checks that the rules and history
   are kept and that the older and newer command lines and daemons understand each other.
1. Run the **Create a release PR** workflow (Actions → Create a release PR → patch / minor / major). It bumps the
   workspace version in `Cargo.toml` (every crate inherits it), regenerates `CHANGELOG.md` with git-cliff from the
   conventional commits, and opens a pull request titled `Release vX.Y.Z` (branch `release`, label `release`) with the
   release notes as its body. GitHub holds the checks of a pull request opened with `GITHUB_TOKEN` for approval, as
   an outside contributor's: the workflow approves those of the commit it pushed.
2. Review and merge it. The **Release** workflow tags the merge commit, creates the GitHub release with the notes,
   calls **Publish** and starts **Docs** (`gh workflow run`): what `GITHUB_TOKEN` does starts no workflow by itself.
3. **Publish** publishes only a tag whose commit is on `main`; every build checks out that commit. It builds the
   binaries for x86_64 and aarch64 on the oldest supported Ubuntu (so they run with glibc 2.35 or newer) with
   `cargo auditable`, their SBOMs (`<binary>.spdx.json`, Syft), the packages, the Android app (signed with apksigner),
   and the relay image; writes `SHA256SUMS` and its GPG signature; uploads everything to the release; pushes the
   image; attests the provenance of the files and the image and the SBOMs of the binaries and the image; and, for a
   release, publishes the package repositories (below).

Each job holds one credential at most, so that the tools a build runs never meet a secret or a token that can write:

| Job | Holds | Runs |
| --- | --- | --- |
| gate, build, android, image-build, repo-prepare | a read-only token | cargo, Gradle, nfpm, syft, mise, the distributions' containers |
| attest-build, attest-android, attest-image | the OIDC token (and `packages: write` for the image's) | `actions/attest` |
| image-push | `packages: write` | skopeo |
| sign-android | the app signing key, no token | the runner's apksigner and zipalign (its Android SDK) |
| sign-rpms, sign | the GPG key, no token | the runner's rpmsign and gpg; `scripts/sign-release.sh` |
| upload, pages | `contents: write` | gh; git (`scripts/docs-publish.sh`) |

Every push to `main` also updates the `latest` pre-release (the **Latest** workflow): the tag moves to the new
commit, the notes list the unreleased changes, and Publish uploads the same files, signed the same way, with the
version marked as a build of main (`0.1.1-dev.205+abc1234`: the number of commits on main, then the commit; from
`SNITCHHIKER_VERSION_SUFFIX`). The relay image of main is also tagged with it, `-` for `+` (`0.1.1-dev.205-abc1234`).
The pre-release is never marked as GitHub's latest release, so `releases/latest` keeps pointing at the newest
`vX.Y.Z`.

Asset names never change, so `https://github.com/nikarh/snitchhiker/releases/latest/download/<name>` always points at
the newest file:

| Asset | Contents |
| --- | --- |
| `snitchhikerd-x86_64-linux-gnu`, `snitchhikerd-aarch64-linux-gnu` | The daemon and command line (one binary) |
| `snitchhiker_amd64.deb`, `snitchhiker_arm64.deb` | Debian and Ubuntu packages: the binary, the systemd unit, the client group, the configuration |
| `snitchhiker-x86_64.pkg.tar.zst`, `snitchhiker-aarch64.pkg.tar.zst` | The same for Arch Linux |
| `snitchhiker-ui-*`, `snitchhiker-remote-*`, `snitchhiker-relay-*` | The desktop app, remote access and the relay, alone and as packages |
| `snitchhiker-android-foss.apk`, `snitchhiker-android-play.apk` | The Android app |
| `<binary>.spdx.json` | The SBOM of each binary |
| `SHA256SUMS`, `SHA256SUMS.asc` | Checksums of all of the above and their detached GPG signature |

The relay image is `ghcr.io/nikarh/snitchhiker-relay` (amd64 and arm64): `X.Y.Z`, `X.Y` and `latest` for releases;
`main`, `sha-<commit>` and the build's version for builds of main.

Dependabot's pull requests are merged by the **Auto-merge** workflow once every required check is green; its GitHub
Actions updates are merged by hand after a look, since actions run next to the release secrets. Every update waits a
week after its release (`cooldown`).

## Verifying downloads

```sh
base=https://github.com/nikarh/snitchhiker/releases/latest/download
curl -fsSLO "$base/SHA256SUMS" -O "$base/SHA256SUMS.asc" -O "$base/snitchhikerd-x86_64-linux-gnu"
curl -fsSL https://raw.githubusercontent.com/nikarh/snitchhiker/main/docs/signing-key.asc | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

And where each file was built, and what it is made of:

```sh
gh attestation verify snitchhikerd-x86_64-linux-gnu -R nikarh/snitchhiker
gh attestation verify snitchhikerd-x86_64-linux-gnu -R nikarh/snitchhiker --predicate-type https://spdx.dev/Document/v2.3
```

## Reproducing a build

`scripts/build-reproducible.sh` builds the Linux binaries of a commit in the image of `build/Dockerfile`, which pins
the base image by digest, the Ubuntu packages (clang and the eBPF programs' headers among them) by a date of Ubuntu's
snapshot service, rustup by checksum, and Rust by `rust-toolchain.toml`. With `--verify` it builds them twice, at
different paths, and compares. **Publish** builds the released binaries separately, with `cargo auditable`, so they
differ.

To update the packages, move `SNAPSHOT` in `build/Dockerfile` to a later date, and the base image's digest with it.

## One-time setup

### The `release` environment

The workflows use their own `GITHUB_TOKEN`. The `release` environment (Settings → Environments) only allows the
`main` branch and `v*` tags, and holds the signing keys:

| Secret | Value |
| --- | --- |
| `GPG_PRIVATE_KEY` | ASCII armored private key that signs `SHA256SUMS` and the package repositories |
| `GPG_PASSPHRASE` | Its passphrase |
| `ANDROID_KEYSTORE_BASE64` | The Android app's keystore (alias `snitchhiker`), base64 |
| `ANDROID_KEYSTORE_PASSWORD` | Its password, also the key's |

The Play build's Firebase project, when there is one, is in the repository variables `FCM_PROJECT_ID`, `FCM_APP_ID`,
`FCM_API_KEY` and `FCM_SENDER_ID` (read by the build, which runs outside the environment).

### GPG signing key

"snitchhiker releases" (`6CFD4BB8304387DB6245A35F87F91E1FCC9299C5`, ed25519, until 2029-11-14) is in the maintainer's
GPG keyring, its passphrase in the desktop keyring (`secret-tool lookup service snitchhiker-release-gpg`). The public
key is [`signing-key.asc`](signing-key.asc). To set the secrets again:

```sh
secret-tool lookup service snitchhiker-release-gpg | gh secret set GPG_PASSPHRASE --env release --repo nikarh/snitchhiker
secret-tool lookup service snitchhiker-release-gpg \
  | gpg --batch --pinentry-mode loopback --passphrase-fd 0 --armor \
    --export-secret-keys 6CFD4BB8304387DB6245A35F87F91E1FCC9299C5 \
  | gh secret set GPG_PRIVATE_KEY --env release --repo nikarh/snitchhiker
```

## Package repositories

For a release, Publish also builds the signed package repositories and publishes them to GitHub Pages under `/repo/`
beside the docs. They hold the newest release only. In four steps, so that the key never meets the distributions'
tools: sign-rpms signs the rpms (the runner's `rpmsign`); repo-prepare builds the repositories unsigned
(`scripts/package-repos.sh` without a key: apt with `apt-ftparchive`, pacman with `repo-add`, dnf with
`createrepo_c`, each in its distribution's container, after checking the rpms' signatures with the published key)
with the list of what to sign; sign signs them (the Release file, the pacman databases and packages, `repomd.xml`);
pages publishes them (`scripts/docs-publish.sh repo`). The e2e suite installs through such a repository, made and
signed in one go with a throwaway key, on every run.
