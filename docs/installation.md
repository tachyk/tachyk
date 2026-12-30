# Installation

tachyk is distributed as release tarballs, a Homebrew formula, Debian and RPM
packages, a Nix flake, a Cosign-verified install script, a container image, and
Terraform/OpenTofu modules.

Release files are listed on [GitHub Releases](https://github.com/tachyk/tachyk/releases).
Signature verification is described in
[Verifying Release Signatures](../README.md#verifying-release-signatures).

## Install script

The install script is published as a signed release asset (`install.sh` and
`install.sh.sigstore.json`) on every release from `v0.4.0` onward. Cosign
keyless signature verification is **enabled by default** and pinned to the
`tachyk/tachyk` release workflow identity, and the script defaults to the
current release tag (`v0.5.0`) rather than tracking `main`.

Download, verify, and run the signed installer:

```sh
curl -fsSL -o install.sh https://github.com/tachyk/tachyk/releases/download/v0.5.0/install.sh
curl -fsSL -o install.sh.sigstore.json https://github.com/tachyk/tachyk/releases/download/v0.5.0/install.sh.sigstore.json
cosign verify-blob \
  --bundle install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v.+

```sh
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v.+$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

The same script is also available as `install.sh` at the repository root.
Releases from `v0.4.0` onward attach `install.sh` and its Cosign bundle.

The releases `v0.1.0`, `v0.2.1`, and `v0.3.0` were signed by the retroactive
`sign-existing-releases.yml` workflow. Their bundles use that workflow identity,
so `--verify-cosign` rejects them. Verify those releases with the identity in
[Verifying Release Signatures](../README.md#verifying-release-signatures).

## Verifying artifacts with `tachyk verify`

Once `tachyk` is installed, verify any release artifact (binary, tarball,
`SHA256SUMS`, or `install.sh`) offline in pure Rust without shelling out to
`cosign`:

```sh
tachyk verify tachyk-v0.5.0-linux-x86_64.tar.gz \
  --checksums SHA256SUMS \
  --provenance tachyk-0.5.0.intoto.jsonl
```

`tachyk verify` validates the SHA-256 digest, the Sigstore/Cosign v0.3 bundle
(Fulcio certificate chain against the embedded Sigstore Public Good trusted
root, pinned release workflow SAN URI, GitHub Actions OIDC issuer, Rekor
signed entry timestamp, and RFC 6962 Merkle inclusion proof), and the SLSA v1
in-toto provenance subject digest and builder identity.

`tachyk upgrade apply` enforces the exact same supply-chain verification by
default and refuses unsigned, tampered, or wrong-identity binaries.

## Homebrew

The formula in [`packaging/homebrew/tachyk.rb`](../packaging/homebrew/tachyk.rb)
installs the release tarball for macOS (arm64 and x86_64) and Linux (x86_64 and
arm64). From a checkout of this repository:

```sh
brew install --formula ./packaging/homebrew/tachyk.rb
tachyk --version
```

Tagged releases also attach the rendered formula as `tachyk.rb`.

## Debian and Ubuntu

Each tagged release attaches `.deb` packages for `amd64` and `arm64`.
The package installs `/usr/bin/tachyk` and the systemd unit
`/usr/lib/systemd/system/tachyk.service`.

```sh
sudo apt install ./tachyk_<version>_amd64.deb
tachyk --version
```

On arm64, use `tachyk_<version>_arm64.deb`.

The service is installed but not enabled. To run a single-node control plane:

```sh
sudo systemctl enable --now tachyk
systemctl status tachyk
```

The unit runs `tachyk serve --data-dir /var/lib/tachyk --listen 127.0.0.1:7443`
with a systemd dynamic user and `StateDirectory=tachyk`.

## RHEL and Fedora

Each tagged release attaches `.rpm` packages for `x86_64` and `aarch64`.

```sh
sudo dnf install ./tachyk-<version>-1.x86_64.rpm
tachyk --version
sudo systemctl enable --now tachyk
```

On aarch64, use `tachyk-<version>-1.aarch64.rpm`.

## Nix

[`flake.nix`](../flake.nix) builds `tachyk` with
`rustPlatform.buildRustPackage` for `x86_64-linux`, `aarch64-linux`,
`x86_64-darwin`, and `aarch64-darwin`.

```sh
nix build github:tachyk/tachyk
./result/bin/tachyk --version
```

```sh
nix run github:tachyk/tachyk -- --version
```

## Container image

```sh
docker pull ghcr.io/tachyk/tachyk:main
docker run --rm ghcr.io/tachyk/tachyk:main --help
```

Images are signed with Cosign keyless OIDC. See
[Container Image](../README.md#container-image).

## Terraform and OpenTofu

[tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk)
provides modules for public clouds, private clouds, and bare metal. See
[Terraform / OpenTofu Module Sync](terraform-sync.md).

## OpenStack

To run tachyk on OpenStack virtual machines, see [Deploying on OpenStack](openstack.md). The guide covers security groups, cloud-init workers, MTU, floating IPs, server groups, data volumes, and S3-compatible backups. For opt-in node metadata, node cleanup, and Nova autoscaling with `--cloud-provider openstack`, see [Native Nova and Keystone Integration](openstack.md#9-native-nova-and-keystone-integration).

## Preparing a release

Before tagging a release, preview the collected [changelog fragments](../changelog.d/README.md) with `cargo xtask changelog --preview --release <version>`. Run `cargo xtask changelog --release <version>` to merge them into a dated version section in `CHANGELOG.md` and delete the consumed fragments. Land the updated changelog through a pull request before pushing the release tag. New changes should add fragments under `changelog.d/` rather than edit `CHANGELOG.md`.

## Updating package metadata

`cargo xtask render-packages` rewrites the Homebrew formula, the Nix flake
version, and the Debian and RPM metadata from a release checksum file:

```sh
cargo xtask render-packages --version v0.3.0 --checksums packaging/checksums.txt
cargo xtask packages-check
```

`packaging/checksums.txt` records the tarball checksums used by the committed
formula. `cargo xtask check` runs `packages-check`.
 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  install.sh
sh install.sh --version v0.5.0 --install-dir "$HOME/.local/bin"
```

| Option | Meaning |
| --- | --- |
| `--version <tag\|latest>` | Release tag to install (default: `v0.5.0`). |
| `--verify-cosign` | Verify the Cosign keyless bundle of the checksum file (enabled by default). |
| `--sha256-only` | Explicit opt-out that skips Cosign verification and verifies SHA-256 checksums only (prints a warning; also via `TACHYK_SHA256_ONLY=1`). |
| `--install-dir <dir>` | Directory that receives the `tachyk` binary. The default is `/usr/local/bin` for root and `$HOME/.local/bin` otherwise. |

If `cosign` is not on `PATH`, the script fails closed with installation
instructions unless `--sha256-only` (or `TACHYK_SHA256_ONLY=1`) is set.
The signature check is pinned to the `tachyk/tachyk` release workflow and the
GitHub Actions OIDC issuer:

```sh
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/tachyk/tachyk/\.github/workflows/release\.yml@refs/tags/v.+$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS
```

The same script is also available as `install.sh` at the repository root.
Releases from `v0.4.0` onward attach `install.sh` and its Cosign bundle.

The releases `v0.1.0`, `v0.2.1`, and `v0.3.0` were signed by the retroactive
`sign-existing-releases.yml` workflow. Their bundles use that workflow identity,
so `--verify-cosign` rejects them. Verify those releases with the identity in
[Verifying Release Signatures](../README.md#verifying-release-signatures).

## Homebrew

The formula in [`packaging/homebrew/tachyk.rb`](../packaging/homebrew/tachyk.rb)
installs the release tarball for macOS (arm64 and x86_64) and Linux (x86_64 and
arm64). From a checkout of this repository:

```sh
brew install --formula ./packaging/homebrew/tachyk.rb
tachyk --version
```

Tagged releases also attach the rendered formula as `tachyk.rb`.

## Debian and Ubuntu

Each tagged release attaches `.deb` packages for `amd64` and `arm64`.
The package installs `/usr/bin/tachyk` and the systemd unit
`/usr/lib/systemd/system/tachyk.service`.

```sh
sudo apt install ./tachyk_<version>_amd64.deb
tachyk --version
```

On arm64, use `tachyk_<version>_arm64.deb`.

The service is installed but not enabled. To run a single-node control plane:

```sh
sudo systemctl enable --now tachyk
systemctl status tachyk
```

The unit runs `tachyk serve --data-dir /var/lib/tachyk --listen 127.0.0.1:7443`
with a systemd dynamic user and `StateDirectory=tachyk`.

## RHEL and Fedora

Each tagged release attaches `.rpm` packages for `x86_64` and `aarch64`.

```sh
sudo dnf install ./tachyk-<version>-1.x86_64.rpm
tachyk --version
sudo systemctl enable --now tachyk
```

On aarch64, use `tachyk-<version>-1.aarch64.rpm`.

## Nix

[`flake.nix`](../flake.nix) builds `tachyk` with
`rustPlatform.buildRustPackage` for `x86_64-linux`, `aarch64-linux`,
`x86_64-darwin`, and `aarch64-darwin`.

```sh
nix build github:tachyk/tachyk
./result/bin/tachyk --version
```

```sh
nix run github:tachyk/tachyk -- --version
```

## Container image

```sh
docker pull ghcr.io/tachyk/tachyk:main
docker run --rm ghcr.io/tachyk/tachyk:main --help
```

Images are signed with Cosign keyless OIDC. See
[Container Image](../README.md#container-image).

## Terraform and OpenTofu

[tachyk/terraform-null-tachyk](https://github.com/tachyk/terraform-null-tachyk)
provides modules for public clouds, private clouds, and bare metal. See
[Terraform / OpenTofu Module Sync](terraform-sync.md).

## OpenStack

To run tachyk on OpenStack virtual machines, see [Deploying on OpenStack](openstack.md). The guide covers security groups, cloud-init workers, MTU, floating IPs, server groups, data volumes, and S3-compatible backups. For opt-in node metadata, node cleanup, and Nova autoscaling with `--cloud-provider openstack`, see [Native Nova and Keystone Integration](openstack.md#9-native-nova-and-keystone-integration).

## Preparing a release

Before tagging a release, preview the collected [changelog fragments](../changelog.d/README.md) with `cargo xtask changelog --preview --release <version>`. Run `cargo xtask changelog --release <version>` to merge them into a dated version section in `CHANGELOG.md` and delete the consumed fragments. Land the updated changelog through a pull request before pushing the release tag. New changes should add fragments under `changelog.d/` rather than edit `CHANGELOG.md`.

## Updating package metadata

`cargo xtask render-packages` rewrites the Homebrew formula, the Nix flake
version, and the Debian and RPM metadata from a release checksum file:

```sh
cargo xtask render-packages --version v0.3.0 --checksums packaging/checksums.txt
cargo xtask packages-check
```

`packaging/checksums.txt` records the tarball checksums used by the committed
formula. `cargo xtask check` runs `packages-check`.
