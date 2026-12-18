![HodeiShield CLI — by Hodeitek](.github/banner.png)

# HodeiShield CLI

<!-- security-notice:start -->
<!-- security-notice:end -->

[![Latest release](https://img.shields.io/github/v/release/Hodeitek/hodeishield-cli?sort=semver)](https://github.com/Hodeitek/hodeishield-cli/releases/latest)
[![CI](https://github.com/Hodeitek/hodeishield-cli/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Hodeitek/hodeishield-cli/actions/workflows/ci.yml?query=branch%3Amain)
[![License: Apache-2.0](https://img.shields.io/github/license/Hodeitek/hodeishield-cli)](LICENSE)
[![Signed with Sigstore · SLSA provenance](https://img.shields.io/badge/signed_with-Sigstore_%C2%B7_SLSA_provenance-7a5bf5)](docs/verifying-releases.md)

The official command-line client for [HodeiShield](https://hodeishield.com), by
[Hodeitek](https://hodeitek.com). HodeiShield covers third-party risk, supply-chain security and
compliance (NIS2, DORA, ISO 27001, ENS).

Security policy, how to report a vulnerability and where advisories appear: [SECURITY.md](SECURITY.md).

## Quick start

```sh
# Download and unpack the archive for your platform from
# https://github.com/Hodeitek/hodeishield-cli/releases/latest, then:
hodeishield login            # sign in through the browser and pick a tenant
hodeishield vendors list     # your third-party inventory
```

On a server, in a container or in CI there is usually no keychain and `login` stops with an error: use a
[tenant API key](#with-a-tenant-api-key-scripts-ci-servers) instead.

Verify the download before you run it: see [Install](#install) and [Verify a download](#verify-a-download).

Read your third-party inventory, supply-chain alerts, risk register, change requests, compliance posture, evidence and
endpoint agents from a terminal or a script.

- **Reads, with a few explicit writes.** Every command is a `GET` against the public `/v1` API,
  except `alerts acknowledge`, `alerts resolve` and `risks transition` (an API key with the
  `alerts:write` or `risks:write` scope; a sign-in can only read) and `approvals approve` and
  `approvals reject` (a sign-in made with `login --decide`; an API key cannot decide). Each asks you
  to confirm before it changes anything. See [Change an alert](#change-an-alert),
  [Change a risk](#change-a-risk) and [Decide proposals](#decide-proposals).
- **Safe with credentials.** Sign-in tokens live in the system keychain unless you opt in to a
  plain-text file for machines that have none; nothing is ever printed or logged; credentials only travel over HTTPS and are never replayed to a redirect.
- **Built for scripts.** `--json` prints the API's own JSON, exit codes say what went wrong, and
  `HODEISHIELD_API_KEY` works without any interactive step.
- **Verifiable.** Every release is signed with Sigstore (keyless, from GitHub Actions) and carries
  SLSA build provenance.

> The CLI is at version 0.x: commands and output may still change before 1.0. See
> [Stability](#stability) for what may change and how it is announced.

## Install

Download the archive for your platform from the
[latest release](https://github.com/Hodeitek/hodeishield-cli/releases/latest), **verify it** (next
section), and put `hodeishield` (`hodeishield.exe` on Windows) somewhere on your `PATH`. If macOS or
Windows blocks the downloaded binary, see
[If macOS or Windows blocks the binary](#if-macos-or-windows-blocks-the-binary).

| Platform | Archive |
|---|---|
| Linux x86_64 | `hodeishield-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux arm64 | `hodeishield-<version>-aarch64-unknown-linux-musl.tar.gz` |
| macOS (Apple silicon and Intel) | `hodeishield-<version>-universal-apple-darwin.tar.gz` |
| Windows x86_64 | `hodeishield-<version>-x86_64-pc-windows-msvc.zip` |
| Windows arm64 | `hodeishield-<version>-aarch64-pc-windows-msvc.zip` (from 0.4.0) |

`<version>` has no leading `v`: release `v0.7.1` ships `hodeishield-0.7.1-…`. The Linux binaries are
statically linked and run on any distribution. Homebrew and Scoop packages (next section) and a
[container image](#container-image) are also available.

On Linux you need `curl` (or another way to download), `tar`, `gzip` and a CA certificate bundle
(the `ca-certificates` package). Minimal Debian, Ubuntu and Alpine images do not include `curl` or
the bundle: install them first, for example `apt-get install curl ca-certificates` or
`apk add curl ca-certificates`. Verifying a download also needs
[`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) v3 (or v2.4 or newer) and,
for the provenance check, [`slsa-verifier`](https://github.com/slsa-framework/slsa-verifier#installation);
neither is part of a distribution's default install.

From source, with the Rust toolchain installed (pin the release tag you want):

```sh
cargo install --locked --git https://github.com/Hodeitek/hodeishield-cli --tag v0.7.1 hodeishield-cli
```

### Homebrew and Scoop

```sh
brew install hodeitek/hodeishield/hodeishield                  # macOS and Linux
```

```powershell
scoop bucket add hodeishield https://github.com/Hodeitek/scoop-hodeishield
scoop install hodeishield                                       # Windows, per user
```

Scoop itself must be installed first (see [scoop.sh](https://scoop.sh)); on a clean Windows machine
`scoop` is not a known command. `scoop bucket add` needs Git: on a fresh Scoop, run `scoop install git` first. Scoop's own installer
refuses an elevated (administrator) shell unless it is run with `-RunAsAdmin`; installing per user,
from a normal shell, is the recommended way and needs no administrator rights.

Homebrew asks you to trust a formula from a tap other than its own before it loads it
([Tap Trust](https://docs.brew.sh/Tap-Trust)). The full name above adds the tap and trusts only
this formula. If you added the tap before and see "Refusing to load formula … from untrusted
tap", run `brew trust --formula hodeitek/hodeishield/hodeishield` once. There is no need to trust
the whole tap or to turn tap trust off.

The [Homebrew tap](https://github.com/Hodeitek/homebrew-hodeishield) and the
[Scoop bucket](https://github.com/Hodeitek/scoop-hodeishield) are updated from each stable release's own
files and `SHA256SUMS` when it is published, and both check those hashes when installing. Homebrew
also installs the man pages and shell completions. Scoop picks the arm64 build on Windows on Arm
automatically. A winget package has been submitted and is waiting for review by the winget community
repository; it is not available yet.

### Debian, Ubuntu, Fedora, RHEL and other Linux distributions

Signed APT and DNF repositories at `packages.hodeishield.com` provide `.deb` and `.rpm` packages for
x86_64 and arm64, and your system's normal upgrades keep the CLI current. The packages install
`/usr/bin/hodeishield`, the man pages and the bash, zsh and fish completions, and from 0.4.2 the
[user information](docs/user-information.md) in `/usr/share/doc/hodeishield/USER-INFORMATION.md`.

The repositories are signed with this key (RSA 4096); check its fingerprint before trusting it:

```text
AA2A F212 85A9 AB99 0833  9089 35D5 F941 71C1 CD0B
```

It signs with this subkey, the only one in use; `gpg --show-keys --with-subkey-fingerprints` shows it:

```text
DC7E 2403 287C DB08 BD84  AD7D D7E7 2E1B 6356 66B0
```

If the signing subkey is ever replaced, the release notes and a security advisory say so, and list the
fingerprint of the subkey that was revoked.

The commands below check that the downloaded file holds exactly one key, that its fingerprint is the
first one above, and that it carries exactly one usable signing subkey, the one above. Reading the
fingerprint is not enough: a file can hold the real key and a second one, and the second would then be
trusted as well; and an older signing subkey that has since been revoked would pass a check of the
primary key alone. Each command below runs the check first and goes on to install
the key, and to write the repository source, only when it passes; otherwise it prints `STOP` and
deletes the file. The check needs `gpg` (`sudo apt-get install gnupg` on a minimal Debian or Ubuntu
image).

#### Debian, Ubuntu (APT)

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://packages.hodeishield.com/gpg.key -o hodeishield.asc
gpg --show-keys --with-fingerprint --with-subkey-fingerprints hodeishield.asc     # shows both fingerprints above
[ "$(gpg --show-keys --with-colons hodeishield.asc | awk -F: '$1=="pub"{n++} $1=="fpr"&&!f{f=$10} $1=="sub"{s=($12~/s/&&$2!~/[rei]/)} $1=="fpr"&&s{m++;g=$10;s=0} END{if(n==1&&m==1)print f,g}')" = "AA2AF21285A9AB990833908935D5F94171C1CD0B DC7E2403287CDB08BD84AD7DD7E72E1B635666B0" ] \
  && sudo install -m 0644 hodeishield.asc /etc/apt/keyrings/hodeishield.asc \
  && rm hodeishield.asc \
  && echo "deb [signed-by=/etc/apt/keyrings/hodeishield.asc] https://packages.hodeishield.com/apt stable main" \
    | sudo tee /etc/apt/sources.list.d/hodeishield.list \
  || { echo "STOP: the file is not the one key with the fingerprint above, or an install step failed"; rm -f hodeishield.asc; }
sudo apt update && sudo apt install hodeishield
```

Do not install the key into `/etc/apt/trusted.gpg.d`: with `signed-by`, it is trusted for this repository
only. Upgrade with `sudo apt update && sudo apt upgrade` (or `sudo apt install --only-upgrade hodeishield`).

#### Fedora, RHEL, Rocky Linux, AlmaLinux (DNF)

Download the key and check it (it must be exactly one key, with the fingerprints above), then write the repository file below by hand. It turns on
signature checking of both the packages and the repository metadata (`gpgcheck=1`, `repo_gpgcheck=1`)
and reads the key from the file you checked:

```sh
curl -fsSL https://packages.hodeishield.com/gpg.key -o hodeishield.asc
gpg --show-keys --with-fingerprint --with-subkey-fingerprints hodeishield.asc     # shows both fingerprints above
[ "$(gpg --show-keys --with-colons hodeishield.asc | awk -F: '$1=="pub"{n++} $1=="fpr"&&!f{f=$10} $1=="sub"{s=($12~/s/&&$2!~/[rei]/)} $1=="fpr"&&s{m++;g=$10;s=0} END{if(n==1&&m==1)print f,g}')" = "AA2AF21285A9AB990833908935D5F94171C1CD0B DC7E2403287CDB08BD84AD7DD7E72E1B635666B0" ] \
  && sudo install -m 0644 hodeishield.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-hodeishield \
  && rm hodeishield.asc \
  && sudo tee /etc/yum.repos.d/hodeishield.repo > /dev/null << 'REPO' || { echo "STOP: the file is not the one key with the fingerprint above, or an install step failed"; rm -f hodeishield.asc; }
[hodeishield]
name=HodeiShield CLI
baseurl=https://packages.hodeishield.com/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-hodeishield
REPO
sudo dnf install hodeishield
```

The first time, DNF shows the key and asks to import it: confirm only if the fingerprint is the one above.
Upgrade with `sudo dnf upgrade hodeishield`. `sudo apt remove hodeishield` or
`sudo dnf remove hodeishield` uninstalls it.

This README is the only place that states the key's fingerprint and the repository configuration. The
site `packages.hodeishield.com` serves the packages, the indexes and a copy of the key, and points here
for the rest.

#### When the repository key is renewed

The signing key has an expiry date and is extended before it passes. The fingerprint stays the same, so
only your copy of the public key needs refreshing, and it must be refreshed before the old expiry date:
a client that still holds the old copy can reject signatures made after it (DNF 4 does). If `apt update` or `dnf` reports an
expired key, or the release notes announce a renewal, run:

```sh
# Debian, Ubuntu
curl -fsSL https://packages.hodeishield.com/gpg.key -o hodeishield.asc
gpg --show-keys --with-fingerprint --with-subkey-fingerprints hodeishield.asc     # shows both fingerprints above
[ "$(gpg --show-keys --with-colons hodeishield.asc | awk -F: '$1=="pub"{n++} $1=="fpr"&&!f{f=$10} $1=="sub"{s=($12~/s/&&$2!~/[rei]/)} $1=="fpr"&&s{m++;g=$10;s=0} END{if(n==1&&m==1)print f,g}')" = "AA2AF21285A9AB990833908935D5F94171C1CD0B DC7E2403287CDB08BD84AD7DD7E72E1B635666B0" ] \
  && sudo install -m 0644 hodeishield.asc /etc/apt/keyrings/hodeishield.asc \
  && rm hodeishield.asc \
  || { echo "STOP: the file is not the one key with the fingerprint above, or an install step failed"; rm -f hodeishield.asc; }

# Fedora, RHEL, Rocky Linux, AlmaLinux
curl -fsSL https://packages.hodeishield.com/gpg.key -o hodeishield.asc
gpg --show-keys --with-fingerprint --with-subkey-fingerprints hodeishield.asc     # shows both fingerprints above
[ "$(gpg --show-keys --with-colons hodeishield.asc | awk -F: '$1=="pub"{n++} $1=="fpr"&&!f{f=$10} $1=="sub"{s=($12~/s/&&$2!~/[rei]/)} $1=="fpr"&&s{m++;g=$10;s=0} END{if(n==1&&m==1)print f,g}')" = "AA2AF21285A9AB990833908935D5F94171C1CD0B DC7E2403287CDB08BD84AD7DD7E72E1B635666B0" ] \
  && sudo install -m 0644 hodeishield.asc /etc/pki/rpm-gpg/RPM-GPG-KEY-hodeishield \
  && rm hodeishield.asc \
  && { rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE} %{PACKAGER}\n' | awk '/HodeiShield Packages </ { print $1 }' | sudo xargs -r rpm -e; } \
  && sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-hodeishield \
  && sudo dnf clean all \
  || { echo "STOP: the file is not the one key with the fingerprint above, or an install step failed"; rm -f hodeishield.asc; }
```

The `rpm -e` line removes the old copy of the key, which rpm would keep otherwise; it does nothing when
there is none, so the import that follows always runs. The import adds the one you checked. DNF
also keeps its own copy of the key it uses to check repository metadata (`repo_gpgcheck`) in its cache;
`dnf clean all` makes the next DNF command fetch the metadata again, and DNF then replaces that copy with
the key you installed. A test in this repository runs these steps on Rocky Linux 9 (DNF 4) and Fedora
(DNF 5), with and without the old key in the rpm keyring, and then runs `dnf makecache` and an upgrade with
`gpgcheck=1` and `repo_gpgcheck=1`. If `dnf` still reports an expired key after these steps, please open
an issue.

#### A single package file

Each release also attaches the `.deb` and `.rpm` packages (from 0.3.0). Verify the package as in the next
section (it has its own `.sigstore.json` and is listed in `SHA256SUMS`), then:

```sh
sudo apt install ./hodeishield_<version>-1_amd64.deb      # Debian, Ubuntu (arm64: _arm64.deb)
sudo dnf install ./hodeishield-<version>-1.x86_64.rpm     # Fedora, RHEL (arm64: .aarch64.rpm)
```

Upgrading is the same command with the newer package. For a pre-release, the package file names
write the `-` of the version as `~` (as `deb` and `rpm` require).

### Uninstall an archive or install.sh install

Nothing else is installed on the machine, so remove the files you copied. `install.sh` puts the
binary in `/usr/local/bin` or `~/.local/bin` (or the `--dir` you gave) and the man pages in
`share/man/man1` next to it:

```sh
hodeishield logout                      # revokes the sign-in and removes the stored token
rm -f "$(hodeishield config path)"      # optional: the settings
rm "$(command -v hodeishield)"          # the binary
rm -f /usr/local/share/man/man1/hodeishield*.1     # man pages (~/.local/share/man/man1 for ~/.local/bin)
```

Run `hodeishield logout` and `config path` first; with the binary gone neither can run. If you
installed completions from `hodeishield completions`, remove the file where you saved it, usually
`~/.local/share/bash-completion/completions/hodeishield` (bash), `_hodeishield` in a directory of
your `fpath` (zsh) or `~/.config/fish/completions/hodeishield.fish` (fish).

On Windows, `hodeishield logout` first removes the sign-in from Credential Manager, then:

- **Zip:** delete the folder you unpacked it into, and remove it from your `PATH` if you added it
  (the zip never changes `PATH`).
- **MSI:** uninstall from **Settings → Apps** or with `msiexec /x`. This removes the program folder,
  the `PATH` entry and the Apps entry.
- **Scoop:** `scoop uninstall hodeishield`, which removes the program and its shim.

None of these remove the per-user settings in `%APPDATA%\Hodeitek\HodeiShield\config`, one folder
in each user profile that ran `config set`; delete it if you want them gone.

### Windows installer (MSI)

From 0.3.0, each release also publishes
`hodeishield-<version>-x86_64-pc-windows-msvc.msi`, signed with Authenticode like `hodeishield.exe`.
It installs for all users in `%ProgramFiles%\HodeiShield CLI` and adds that folder to the system
`PATH` (open a new terminal afterwards). A newer MSI upgrades an older one in place; uninstall from
**Settings → Apps** or with `msiexec /x`.

Because it installs for all users, the MSI needs an administrator. Run by a standard user, the
silent install fails: with exit code 1603 on Windows 11 (the log shows error 1925, not enough
privileges to install for all users) and with 1625 on Windows Server 2022, whose default Windows
Installer policy blocks installs by standard users. Run interactively, User Account Control asks
for an administrator's user name and password. Without administrator rights, use the zip (no
installation, no elevation) or Scoop (per user) instead.

Silent installation, for Intune, Group Policy or any other deployment tool:

```powershell
$p = Start-Process msiexec -Wait -PassThru -ArgumentList '/i hodeishield-<version>-x86_64-pc-windows-msvc.msi /qn /norestart /l*v hodeishield-install.log'
$p.ExitCode      # 0 = installed, 3010 = installed and a restart is pending
# uninstall
$p = Start-Process msiexec -Wait -PassThru -ArgumentList '/x hodeishield-<version>-x86_64-pc-windows-msvc.msi /qn /norestart /l*v hodeishield-uninstall.log'
$p.ExitCode
```

Run `msiexec` through `Start-Process -Wait -PassThru` in PowerShell. Called directly, as
`msiexec /i ...`, it returns at once while the installer keeps running, and `$LASTEXITCODE` is not
updated (it keeps the value of an earlier command), so a script would carry on before the install
is done and could not tell whether it worked. From `cmd.exe`, use `start /wait msiexec /i ...`. Deployment tools such as Intune and Group Policy
run the installer themselves and wait for it as usual.

- **Intune:** add it as a *Line-of-business app* (MSI), or as a *Windows app (Win32)* whose install
  command is the plain command line
  `msiexec /i hodeishield-<version>-x86_64-pc-windows-msvc.msi /qn /norestart` (and the same with
  `/x` to uninstall), not the PowerShell snippet above. Intune reads the product code from the MSI for detection.
- **Group Policy:** *Computer Configuration → Policies → Software Settings → Software installation*,
  assign the MSI from a network share that the computers can read.
- Every version shares the upgrade code `{32B34E35-7A3F-422A-AC44-59204CD0D59D}`, which detection
  rules and inventory tools can use to find any installed version.

### Install script (Linux and macOS)

From 0.3.0, each release also publishes `install.sh`, signed like the archives. It
downloads the archive for your platform, checks it against `SHA256SUMS` and its Sigstore signature,
and installs `hodeishield` (and its man pages) in `/usr/local/bin` when writable, otherwise
`~/.local/bin`. Do not pipe it into a shell: download it, verify it, read it, then run it.

```sh
v=<version>   # e.g. the latest release, without the leading v
curl -fsSLO https://github.com/Hodeitek/hodeishield-cli/releases/download/v$v/install.sh
curl -fsSLO https://github.com/Hodeitek/hodeishield-cli/releases/download/v$v/install.sh.sigstore.json
cosign verify-blob --bundle install.sh.sigstore.json \
  --certificate-identity https://github.com/Hodeitek/hodeishield-cli/.github/workflows/release.yml@refs/tags/v$v \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push install.sh
less install.sh
sh install.sh --version $v
```

It needs `cosign` v3, or v2.4 or newer, to check the archive's signature, and stops if it is missing
or older; `--no-verify` skips that check (the checksum still runs). To check `install.sh` itself with
cosign v2 as above, add `--new-bundle-format` to `cosign verify-blob`. `sh install.sh --help` lists
the options (`--dir`, `--no-man`).

### Container image

From 0.4.0, each stable release also publishes a multi-architecture (`linux/amd64`, `linux/arm64`)
image at `ghcr.io/hodeitek/hodeishield-cli`, for CI jobs and container pipelines. It holds only the
release's own `hodeishield` binary (plus `LICENSE` and `NOTICE` in `/licenses/`) on a
[distroless](https://github.com/GoogleContainerTools/distroless) static base (no shell, no package
manager, CA certificates included) and runs as a non-root user. There is no `latest` tag: use the
exact version, or better its digest. The image carries no documentation: the
[user information](docs/user-information.md) for a version is in that release's tag, and, from
0.4.2, as `USER-INFORMATION.md` in its archives.

```sh
v=0.7.1   # the version you want
docker pull ghcr.io/hodeitek/hodeishield-cli:$v
docker run --rm -e HODEISHIELD_API_KEY ghcr.io/hodeitek/hodeishield-cli:$v vendors list
```

`HODEISHIELD_API_KEY` is passed through from your environment (`-e NAME` without a value) so the key
never appears on the command line. `hodeishield login` does not work in a container (there is no
browser and no system keychain): use a tenant API key, see
[Servers, containers and remote sessions](#servers-containers-and-remote-sessions).

The image is signed by digest with cosign (keyless) and carries the release's CycloneDX SBOM as a
signed attestation. Verify both before you rely on the image:

```sh
v=0.7.1
image=ghcr.io/hodeitek/hodeishield-cli:$v
cosign verify $image \
  --certificate-identity https://github.com/Hodeitek/hodeishield-cli/.github/workflows/container-image.yml@refs/tags/v$v \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger release

cosign verify-attestation --type cyclonedx $image \
  --certificate-identity https://github.com/Hodeitek/hodeishield-cli/.github/workflows/container-image.yml@refs/tags/v$v \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger release
```

Both commands print the digest they verified; pin that digest
(`ghcr.io/hodeitek/hodeishield-cli@sha256:...`) in your pipeline, since a tag can be moved and a
digest cannot. The binary in the image is the one in the release's Linux musl archives, checked
against the release's signed `SHA256SUMS` before the image is built. The image's own base image is
pinned by digest in [packaging/container/Dockerfile](packaging/container/Dockerfile).

### Man pages

From 0.2.0, the Linux and macOS archives include a man page for every command in `man/`. To read
them with `man`, copy them into a directory on your man path, for example:

```sh
sudo mkdir -p /usr/local/share/man/man1
sudo cp hodeishield-<version>-<target>/man/*.1 /usr/local/share/man/man1/
man hodeishield-vendors-list
```

## Verify a download

Each release has a `SHA256SUMS` file, a Sigstore bundle (`*.sigstore.json`) for every file listed in
`SHA256SUMS` and for `SHA256SUMS` itself, and SLSA provenance (`hodeishield.intoto.jsonl`). In short:

```sh
grep hodeishield-0.7.1-x86_64-unknown-linux-musl.tar.gz SHA256SUMS | sha256sum -c -

cosign verify-blob hodeishield-0.7.1-x86_64-unknown-linux-musl.tar.gz \
  --bundle hodeishield-0.7.1-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity https://github.com/Hodeitek/hodeishield-cli/.github/workflows/release.yml@refs/tags/v0.7.1 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push
```

On Windows, PowerShell has no `sha256sum`: compare the hash of the zip or MSI with its line in
`SHA256SUMS`. `cosign` for Windows is a `cosign-windows-amd64.exe` download on its
[release page](https://github.com/sigstore/cosign/releases) (`winget install sigstore.cosign` may
fail with a missing-source error), and the same `verify-blob` command works with Windows paths:

```powershell
(Get-FileHash .\hodeishield-0.7.1-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
Select-String hodeishield-0.7.1-x86_64-pc-windows-msvc.zip SHA256SUMS      # the two hashes must match
# the same two lines with .msi for the MSI
cosign verify-blob .\hodeishield-0.7.1-x86_64-pc-windows-msvc.zip `
  --bundle .\hodeishield-0.7.1-x86_64-pc-windows-msvc.zip.sigstore.json `
  --certificate-identity https://github.com/Hodeitek/hodeishield-cli/.github/workflows/release.yml@refs/tags/v0.7.1 `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  --certificate-github-workflow-trigger push
```

A valid signature proves the file was built by this repository's release workflow from exactly that
tag, with no long-lived key involved; put your version in the identity rather than matching any tag. The full steps, including the provenance check with `slsa-verifier`, are in
[docs/verifying-releases.md](docs/verifying-releases.md).

### If macOS or Windows blocks the binary

From 0.2.0, `hodeishield.exe` is signed with Authenticode, so Windows accepts it;
[docs/verifying-releases.md](docs/verifying-releases.md) shows how to check the signature. The macOS
binary is signed with an Apple Developer ID and notarized only in a release where that signing was
switched on; the run summary and release notes say whether it was. Otherwise, and for Windows versions
before 0.2.0, a copy downloaded with a browser can be blocked or flagged. The cosign check above is
the proof that the file is genuine; once it passes, unblock the binary as follows.

**macOS.** Gatekeeper may refuse to open `hodeishield` ("Apple could not verify… is free of
malware"). Verify the download first, then allow the binary in System Settings: after the first
blocked attempt, open **System Settings → Privacy & Security**, scroll down to the message about
`hodeishield`, click **Allow Anyway** and authenticate. Then run the command again and choose
**Open Anyway** in the dialog that appears; later runs show no dialog. Older macOS versions may show
**Open Anyway** directly in System Settings. The dialog's wording and button labels follow the
system language, so they may differ from the English text quoted here.

Or remove the quarantine attribute from the unpacked binary:

```sh
xattr -d com.apple.quarantine ./hodeishield   # "No such xattr" means there was nothing to remove
```

A browser download sets that attribute, and unpacking the archive with `tar` in Terminal keeps it
on the binary, so the block still applies. A download with `curl` does not set it in the first
place:

```sh
curl -LO https://github.com/Hodeitek/hodeishield-cli/releases/download/v0.7.1/hodeishield-0.7.1-universal-apple-darwin.tar.gz
```

**Windows.** SmartScreen can warn about a signed file that is still new to it, and versions before
0.2.0 are not signed at all. To avoid the warning, unblock the archive before unpacking it, so the
executable does not inherit the download mark:

```powershell
Unblock-File .\hodeishield-<version>-x86_64-pc-windows-msvc.zip
Expand-Archive .\hodeishield-<version>-x86_64-pc-windows-msvc.zip
```

If you already unpacked it, run `Unblock-File` on `hodeishield.exe` instead. Windows PowerShell
5.1's `Expand-Archive` does not copy the download mark to the unpacked files, so unblocking matters
when you unpack with File Explorer's "Extract All" or another tool that carries the mark over.
If SmartScreen still shows "Windows protected your PC", choose **More info → Run anyway** («Más
información → Ejecutar de todos modos» on a Spanish system).

## Authenticate

### With a tenant API key (scripts, CI, servers)

Create a key in [the app](https://app.hodeishield.com) under **Settings → API keys**, with only the
scopes you need (the read scopes; add `alerts:write` only for a key that changes alerts and `risks:write` only for a key that moves risks), and export it:

```sh
export HODEISHIELD_API_KEY=hsk_...
hodeishield whoami
```

When `HODEISHIELD_API_KEY` is set it is used for every call, whatever else is configured. Keep it in
your CI's secret store; the CLI never prints it.

`whoami` asks the API who the credential is and shows the tenant it reads (name and id), its
organisation and, for a key, its scopes; for a sign-in, also the signed-in user when the service
provides it; for a portfolio key, the MSSP and how many client tenants it
can select. With `--json` these are the `tenant`, `organization`, `portfolio` and
`credential_scopes` fields. For a tenant API key (which always expires: an expiry is required, at most 365 days, and there are no
never-expiring keys), `whoami` also shows when (a `Key
expires` line, and `credential_expires_at` in `--json`, null when there is no expiry or the API
cannot say), and warns on standard error when the key expires within 14 days or has already expired.
If the API cannot be reached or fails on its side, `whoami` still shows
the local settings, leaves those fields null, says why on standard error and exits 0. If the API
does not accept the credential (revoked, expired or mistyped), it does the same but exits 3, like
every other command, so a script can tell that the profile is signed out.

### By signing in (people)

```sh
hodeishield login            # opens the browser; the app redirects back to 127.0.0.1
hodeishield login --device   # no browser here: approve a short code from another device
hodeishield login --no-browser   # print the sign-in URL instead of opening a browser
hodeishield login --decide   # also ask for permission to decide proposals (see Decide proposals)
hodeishield whoami
hodeishield logout           # revokes the token at the app and removes it from the keychain
```

You sign in to [app.hodeishield.com](https://app.hodeishield.com) as usual (2FA, passkey or SSO), and
on the consent screen you choose **the one tenant** the CLI may read. A sign-in token never covers
more than that tenant, and it only reads: [changing an alert](#change-an-alert) or [a risk](#change-a-risk) needs an API key. The one exception is a sign-in made with `login --decide`, which can also [decide proposals](#decide-proposals); a plain `login` never asks for that.

When the sign-in ends, the browser shows a short page in the language of the browser (English, Spanish,
German, French, Italian or Basque; English otherwise) that says whether it worked and that you can close the tab.

To use an unrelated tenant, define another profile and sign in to it:

```sh
hodeishield config set --profile client-b api_url https://api.hodeishield.com
hodeishield login --profile client-b
```

A profile that has not been defined is refused (`Profile ... is not defined`).

Two profiles signed in as the same user, to the same tenant, with the same flow (browser or
`--device`) share one sign-in at the app: logging out of either one signs out both. Profiles on
different tenants, or one signed in with the browser and the other with `--device`, are independent.

`login` first checks that the selected token store is available and stops before opening the browser
or showing a code if it is not. On a machine without a keychain, see
[Servers, containers and remote sessions](#servers-containers-and-remote-sessions).

An MSSP reads its clients with one credential instead: see
[Several tenants (MSSP)](#several-tenants-mssp).

With `--device`, open the address the CLI prints on any device and **type the code by hand**: the app
does not accept a link with the code filled in, on purpose.

The CLI asks for the read scopes its commands need (vendors, alerts and risks; incidents; AI systems; change requests; every
compliance framework the app offers; evidence; endpoints; reports) and for a refresh token. To ask for fewer, set them:
`hodeishield config set oauth_scopes "supply_risk:read offline_access"`.

The token is kept in the system keychain (macOS Keychain, Windows Credential Manager, or the Secret
Service — GNOME Keyring, KWallet — on Linux) and refreshed automatically, also when the app ends an
access token early. Without a keychain, signing in is refused rather than falling back to a file;
the file store below is an explicit choice, never a fallback.

The keychain can also be out of reach in a session that has one on the machine, such as an SSH or
other remote logon on Windows. With no API key set, commands then stop with exit code 3 and say that
the system keychain is not available in this session; set `HODEISHIELD_API_KEY` in remote or
automated sessions. `login` and `logout` exit 1 in that case, not 3. With the key set, the keychain
is not read at all.

To cut the CLI's access from elsewhere, revoke it in [the app](https://app.hodeishield.com) under
**Account → Applications**. Signing out of the web app does not cut it.

### Servers, containers and remote sessions

Where there is no desktop session (an SSH server, a container, WSL without a desktop, a CI runner)
there is usually no keychain either, and `hodeishield login` stops before it opens a browser or shows
a code. You have two options, in this order of preference:

1. **A tenant API key** (see [With a tenant API key](#with-a-tenant-api-key-scripts-ci-servers)).
   It works everywhere, needs no storage on the machine, can be limited to the read scopes you need
   and is the right choice for containers and CI. Do not sign in during `docker build`, and never
   commit or publish a container in which someone has signed in.
2. **A plain-text token file, if you want to sign in as yourself** on a machine you control, such as
   a jump host. You opt in explicitly, and the trade-off is that the tokens are stored
   **unencrypted** in a file that only your user can read. Anyone who can read your files, such as
   `root`, a backup, a snapshot or a copy of your home directory, can use the refresh token:
   - **How long.** At most 90 days from the sign-in, however often the session is refreshed, and
     at most 30 days after the CLI last refreshed it. It ends earlier with `hodeishield logout`, when
     you change or reset your password, when an administrator revokes it, when you are removed from
     the tenant, or when you revoke the access in the app under **Account → Applications**.
   - **Reuse is detected.** Each refresh replaces the refresh token. If someone refreshes with a
     copy of your file, the next refresh by your own CLI is seen as a reuse of an old token and
     ends the session for both. An unexpected "sign in again" is a reason to revoke the access in
     the app and check who could read the file.

   ```sh
   export HODEISHIELD_TOKEN_STORE=plaintext-file   # or: hodeishield config set token_store plaintext-file
   hodeishield login --device
   hodeishield whoami
   hodeishield logout                              # revokes the tokens, then deletes the file
   ```

   - **Where.** One file per profile in the sessions directory of your state directory:
     `$XDG_STATE_HOME/hodeishield/sessions/` (by default `~/.local/state/hodeishield/sessions/`) on
     Linux, and `~/Library/Application Support/com.Hodeitek.HodeiShield.sessions/` on macOS (next to,
     not inside, the folder that holds the configuration file). The configuration file never holds
     a token, and the file names are a hash of the profile name, not the name itself (a hash of a
     guessable name can be reversed, so do not treat it as hiding the profile). The parents of that
     directory, such as your state directory, must not be writable by other users.
   - **Checks.** The directory is created with mode 700 and the files with mode 600, written by
     replacing the file atomically. On every read and write the CLI refuses, and does not repair, a
     file or directory that is a symbolic link, belongs to another user, or is open to group or
     others. Commands that need a credential then stop with exit code 3 (`login` and `logout`: 1) and
     tell you what is wrong; fix it yourself (`chmod`), and revoke the tokens in the app if someone
     else could have read them. Temporary files left by a write that was interrupted are removed
     the next time that profile is saved or signed out.
   - **Do not run it as `root` or with `sudo` for your user.** A run as `root` that uses your home
     directory can create root-owned directories there, which your own runs then refuse (and
     `root` refuses yours, since they belong to another user). Sign in with the user that will run
     the commands.
   - **No fallback.** The setting must be the same on every command, and the CLI never switches
     between the keychain and the file on its own. Tokens are not moved when you change it: sign out,
     change the setting, sign in again. The values are `plaintext-file` and `keychain` (the default);
     anything else is an error.
   - **Network home directories.** Do not keep the state directory on NFS or another shared file
     system: the file would be readable by the server's administrators and by `root` on other
     machines that mount it, and its permissions are not enforced the same way. On Linux the CLI
     warns on `login` when the directory is on NFS or SMB; it does not stop you. Point
     `XDG_STATE_HOME` at a local directory instead.
   - **Deleting is not revoking.** `logout` revokes the tokens at the app and then deletes the file,
     but removing the file by hand, or restoring it from a backup, does not end the session. Only
     revoking does.
   - **Not on Windows yet.** Windows has no permission bits to check, so selecting the file store
     there is refused with exit code 1, before anything is asked of the app.

## Use

```sh
hodeishield vendors list --criticality critical
hodeishield vendors get 0b8f2a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e
hodeishield alerts list --status open --since 2026-01-01T00:00:00Z
hodeishield alerts get 7c1e0a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e   # includes the ATT&CK techniques
hodeishield risks list --min-inherent-score 15 --sort inherent_score
hodeishield incidents list --status open --severity high   # with each incident's notification deadlines
hodeishield incidents get 7b1f0c2e-5d3a-4c8e-9a41-2f6d8e0b7c13
hodeishield ai-systems list --risk-class high_risk --lifecycle-status in_use
hodeishield ai-systems get 0d9e4a7c-3b2f-4e51-8c60-a1b2c3d4e5f6
hodeishield changes list --status scheduled --created-from 2026-11-01
hodeishield compliance posture nis2
hodeishield compliance controls --framework nis2 --status missing
hodeishield compliance controls nis2 --status missing   # the framework as a positional works on both commands
hodeishield compliance posture --framework nis2          # ...and as --framework / -f
hodeishield evidence list --expiring-before 2026-12-31T00:00:00Z
hodeishield endpoints list --status active
hodeishield reports list --type monthly --status completed
hodeishield alerts acknowledge 7c1e0a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e   # writes: asks first, API key only
hodeishield alerts resolve 7c1e0a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e --reason "Patched in 2.4.1"   # writes
hodeishield risks transition 5d2b7a10-1c3e-4f6a-8b9c-0d1e2f3a4b5c --to assessed   # writes: asks first, API key only
hodeishield login --decide                       # once, to be allowed to decide
hodeishield approvals list                       # the proposals you may approve
hodeishield approvals approve 9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d --reason "Checked the payload"   # records the approval only
```

```console
$ hodeishield vendors list --criticality critical
ID                                    NAME             DOMAIN               CRITICALITY  ACTIVE  LAST SCAN
0b8f2a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e  Example Hosting  hosting.example.com  critical     yes     2026-09-27 06:12Z
5c1d9e0a-3b7f-4a2e-8c6d-2e4f6a8b0c1d  Sample Payments  pay.example.net      critical     yes     2026-09-26 22:40Z
```

```console
$ hodeishield incidents list --severity high
REF            TITLE                              SEVERITY  STATUS         TYPE           DETECTED           DEADLINES
INC-2026-0012  Credential stuffing on the portal  high      investigating  cybersecurity  2026-11-10 09:30Z  2 (1 overdue)
$ hodeishield ai-systems list --risk-class transparency
ID                                    NAME               RISK CLASS    LIFECYCLE  TYPE  DEPARTMENT
0d9e4a7c-3b2f-4e51-8c60-a1b2c3d4e5f6  Support assistant  transparency  in_use     llm   Customer care
```

`incidents` needs the `incidents:read` scope and `ai-systems` the `ai_systems:read` scope. A sign-in
asks for both when the app offers them; if you signed in with an older version, run
`hodeishield login` again. A key needs them added in the app, under **Settings → API keys**. When the
credential lacks the scope, the command exits with code 4 and names it; when the tenant's plan does not
include the module, it says so and names the module. `incidents list` takes `--status`, `--severity`,
`--type` and `--sort` (`detected_at`, `created_at`, `updated_at`); `ai-systems list` takes
`--risk-class`, `--lifecycle-status`, `--vendor` and `--sort` (`created_at`, `updated_at`, `name`).
Both take the paging options below and `--csv`; `get` shows one entry, and with `--json` prints the API's
answer unchanged.

Lists show one page (50 items by default); `--page`, `--per-page` (up to 200) and `--all` walk the
rest. `--all` stops with an error past 100,000 items (or 1,000 pages); narrow the list with filters
or walk it with `--page`. Every list except `tenants list` takes `--sort` and `--order`; `--help` on any command lists
what it accepts. Short forms: `-v` for `--verbose`, `-q` for `vendors list --query`, `-f` for
`compliance controls --framework` and `-o` for `reports download --output`.

### Change requests

`changes list` shows the change-management register of the tenant: reference (`CHG-<year>-<number>`),
title, status, type, category, risk level and the planned and carried-out dates. It is read only and
needs the scope `changes:read`; without it the command exits with code 4 and names the scope. It
takes `--status`, `--type` (`normal` or `emergency`), `--category`, `--created-from` and
`--created-to` (dates, `YYYY-MM-DD`, UTC), `--sort` (`created_at`, `planned_start_at` or
`implemented_at`), `--order`, `--page`, `--per-page`, `--all`, `--json` and `--csv`, like the other
lists. The approval counts and the other fields are in the `--json` and `--csv` output.

```sh
hodeishield changes list --type emergency --sort planned_start_at --order asc
```

### Reports

`reports list` and `reports get` show the reports generated for the tenant; `reports download`
saves a completed report's file:

```console
$ hodeishield reports list --status completed
ID                                    TYPE     TITLE              PERIOD                    STATUS     CREATED
7d3e1f2a-4b5c-4d6e-8f70-81a2b3c4d5e6  monthly  September summary  2026-09-01 to 2026-09-30  completed  2026-10-01 06:00Z
$ hodeishield reports get 7d3e1f2a-4b5c-4d6e-8f70-81a2b3c4d5e6     # includes download_formats
$ hodeishield reports download 7d3e1f2a-4b5c-4d6e-8f70-81a2b3c4d5e6 --format xlsx --locale es
Saved monthly-2026-09.xlsx (48213 bytes).
```

- `--type` (also `--report-type`) and `--status` list the values the API publishes in `--help`; like
  the other listed filters, a value that is not listed gets a warning and is still sent as typed.
- `--format` is `pdf` (the default) or `xlsx`, and `--locale` one of `es`, `en` (the default), `de`,
  `fr`, `it` and `eu`. `reports get` lists the formats a report can be downloaded in.
- Without `--output`, the file is saved in the current directory under the name the API suggests,
  reduced to a plain stem: only its last part is kept, every character other than an ASCII letter,
  a digit, `.`, `_` and `-` becomes `_`, leading dots and dashes and trailing dots are dropped and
  everything from the first `.` on is cut. The extension is always that of the format (`.pdf` or
  `.xlsx`), never the one the API suggested, so `conftest.py` is saved as `conftest.pdf`. When
  nothing usable is left, or the name is too long or a reserved Windows device name, the name is
  `report-<id>.<format>`. The name is never used as a path.
- `--output <PATH>` saves it there instead; a directory saves it there under the suggested name.
  `--output -` writes the file to standard output, and is refused (exit code 2) when standard
  output is a terminal; the note `Wrote <size> to standard output.` then goes to standard error
  (not with `--json`).
- An existing file is never replaced unless `--force` is given. The file is written next to its
  destination and then put in place, so the path never holds part of a file. On Unix, the saved
  file is readable only by you (mode 0600); `--force` keeps the permissions of the file it replaces.
  The directory is checked before the download starts.
- The note `Saved <path> (<size>).` goes to standard error. With `--json`, standard output holds
  `{"path": ..., "bytes": ..., "content_type": ...}` instead, and there is no note.
- A report that is still being generated, that failed, that has no file in that format, or whose file
  is larger than the API serves (20 MiB) fails with exit code 1 and says which. Each download is
  recorded in the tenant's audit trail.

### Change an alert

Two commands change data. Every other command reads.

```sh
hodeishield alerts acknowledge <id> [--reason TEXT] [--yes]   # "someone is on it"; it stays unresolved
hodeishield alerts resolve <id> --reason TEXT [--yes]         # closes it; --reason is required
```

- **They ask first.** Before it writes, the command reads the alert and shows its id, title,
  severity and status, and the change it is about to make, then asks `Proceed? [y/N]`. Only `y` or
  `yes` goes ahead; anything else, or the end of input, cancels (exit code 1) and sends nothing.
  `--yes` (`-y`) skips the question, for scripts.
- **No terminal, no write.** When standard input is not a terminal and `--yes` is missing, the
  command refuses with exit code 2 and sends nothing. A script says explicitly that it means it.
- **API key only.** The API accepts these writes from a **tenant API key** that holds the
  `alerts:write` scope, or from an MSSP **portfolio key** that holds it (name the client with
  `--tenant`, as for reads). A sign-in made with `hodeishield login` cannot write: the command says
  so, exits with code 4 and sends nothing. Only a user whose role may close alerts in the app can
  grant `alerts:write`; no read scope implies it.
- **The key acts as the user who created it**, checked on every request. If that user was demoted,
  suspended or removed, the write is refused (exit code 4). A portfolio key held by an MSSP analyst
  closes only medium and low alerts.
- **`--reason`** is kept in the tenant's audit trail, which records every change with the key id.
  `resolve` needs 2 to 500 characters; `acknowledge` takes one optionally.
- **Repeating is safe.** An alert that is already in the state asked for is not touched: the command
  prints `already acknowledged: nothing changed` (or `resolved`) and exits 0. With `--json` it prints
  the API's `{"data": {...}, "changed": true|false}`; `data` is the alert's state after the request
  (`status`, `acknowledged_at`, `resolved_at`, `resolution_reason`, `updated_at`).
- **Refusals.** An alert that is already resolved cannot be acknowledged, and one that changed
  between the read and the write is not touched: both exit with code 1 and say nothing was changed.
  A tenant whose licence is not in force, or is in its grace period, exits with code 8. The write
  rate limit is separate from the read one: when it is used up the command exits with code 6.

```console
$ hodeishield alerts resolve 7c1e0a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e --reason "Patched in 2.4.1"
Alert 7c1e0a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e
  title:    Example advisory
  severity: high
  status:   open
Change: resolve it, reason: Patched in 2.4.1
Proceed? [y/N] y
Resolved alert 7c1e0a52-6a0e-4d5c-9d3e-1f2a3b4c5d6e (status: resolved).
```

### Change a risk

One command moves a risk-register entry along its lifecycle.

```sh
hodeishield risks transition <id> --to STATUS [--note TEXT] [--yes]
```

`STATUS` is one of `identified`, `assessed`, `treatment_planned`, `treatment_implemented` and
`closed`. The lifecycle allows `identified` to `assessed`, `assessed` to `treatment_planned`,
`treatment_planned` to `treatment_implemented`, `treatment_implemented` to `closed`, and `closed`
back to `assessed`; any other move is refused (exit code 1, and the message says where the risk may
go from its current status).

- **It asks first, like the alert writes.** The command reads the risk, shows its id, title and
  status and the change, and asks `Proceed? [y/N]`. `--yes` (`-y`) skips the question; with no
  terminal and no `--yes` it refuses with exit code 2 and sends nothing.
- **API key only.** It needs a tenant API key, or a portfolio key (name the client with `--tenant`),
  that holds the `risks:write` scope. A sign-in made with `hodeishield login` cannot write: the
  command says so, exits with code 4 and sends nothing. The key acts as the user who created it, and
  only an administrator role of the tenant may move a risk.
- **`--note`** (at most 2000 characters) is kept in the risk's history and in the tenant's audit trail.
- **Repeating is safe.** A risk that already has the status asked for is not touched: the command
  prints `already <status>: nothing changed` and exits 0. With `--json` it prints the API's
  `{"data": {...}, "changed": true|false}`.
- **Refusals** keep the exit codes of the alert writes: 4 for a role or creator that may not do it,
  8 for a licence not in force (or in its grace period), 6 for the write rate limit. A write is never
  sent again after a transport or gateway error.

### Decide proposals

Software and agents can propose an action that a person has to approve. These commands list the
proposals waiting for you and record your decision. They need a sign-in, not an API key.

```sh
hodeishield login --decide                              # once, then every 15 minutes (see below)
hodeishield approvals list [--class C] [--module M] [--expires-before WHEN] [--sort S]
hodeishield approvals approve <id> --reason TEXT [--yes]
hodeishield approvals reject <id> --reason TEXT [--yes]
```

- **Opt in at sign-in.** A plain `hodeishield login` never asks for permission to decide
  (`act:decide`). `login --decide` does, on top of the normal scopes, and tells you first that the
  sign-in will ask you to confirm your identity again (your second factor or password). If the
  server does not grant it (decisions can be switched off), the command says so plainly, exits with
  code 4 and does not claim success; the sign-in still works for reading.
- **The list is what you may approve.** The server decides what is listed: a proposal you could not
  approve is not shown. The table has a `PROPOSED BY YOU` column; `--json` is the API's answer, with
  each proposal's `payload` (exactly what it would write) and its `rationale`.
- **Approving does not carry the action out.** `approvals approve` only records your approval. The
  service carries the action out later, with its own checks, and only before the approval lapses
  (15 minutes); the answer shows that time. `approvals reject` records a rejection, with the reason,
  and nothing is carried out.
- **They ask first.** Before it decides, the command shows the proposal from your list (what it would
  write and why it was proposed) and asks `Proceed? [y/N]`. `--yes` skips the question; with no
  terminal and no `--yes` it refuses with exit code 2 and sends nothing. Without `--yes`, a proposal that is not in
  your list cannot be approved from here (exit code 5); it can still be rejected, and the question
  then shows the id alone.
- **The 15-minute window.** A decision, and the list itself, need a sign-in whose identity was
  confirmed in the last 15 minutes. Refreshing the sign-in does not extend it. When the window has
  passed, the command says so (exit code 4): run `hodeishield login --decide` and try again.
- **Not with an API key.** The CLI refuses before sending anything when `HODEISHIELD_API_KEY` is set
  (exit code 4), and shows the API's own refusal for any other credential that is not a sign-in made
  with the CLI.
- **`--reason`** is required (1 to 1000 characters) and kept in the tenant's audit trail with your name.
- **Refusals** each have their own message: a role that may not decide (`ROLE_NOT_PERMITTED`), your
  own proposal (`OWN_PROPOSAL`), an account that no longer reaches the tenant
  (`WRITE_ACTOR_UNRESOLVED`), a module the plan does not include (`MODULE_NOT_ENTITLED`), all exit
  code 4; a proposal that expired (`PROPOSAL_EXPIRED`), was already decided (`ALREADY_DECIDED`),
  cannot be decided (`NOT_DECIDABLE`) or whose tenant has actions paused (`ACTIONS_PAUSED`), all exit
  code 1; and the limit of decisions per minute, exit code 6. A decision is never sent again after a
  transport or gateway error.

```console
$ hodeishield approvals approve 9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d --reason "Checked the payload"
Proposal 9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d
  action:          create_task
  proposed by you: no
  proposed via:    agent
  why:             The keys are old.
  expires:         2026-11-25T09:00:00Z
  it would write:
    {
      "title": "Rotate keys"
    }
Change: approve it, reason: Checked the payload. This only records your approval; it does not carry the action out.
Proceed? [y/N] y
Approval recorded for proposal 9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d (status: approved; ledger entry 11111111-2222-4333-8444-555555555555).
The action has not been carried out: approving only records your decision. The service carries it out later, with its own checks, only before 2026-11-18T10:15:00Z (the approval lapses after that).
```

### Several tenants (MSSP)

An MSSP reads all of its client tenants with **one** credential: a **portfolio key**, created in the
app by an organisation administrator of an active MSSP organisation, in the MSSP area (API keys).
Nobody else can create one: not a tenant administrator, and not a platform operator acting outside
an MSSP organisation. You do not need
a profile, a key or a sign-in per client, and you should not set them up that way.

A portfolio key reads, plus the two write scopes `alerts:write` and `risks:write` (see [Change an alert](#change-an-alert) and [Change a risk](#change-a-risk)) when an
organisation administrator grants it; it always expires (90 days by default and at most 90 days after it is created, whatever
expiry was set), and works on the HodeiShield API only. It stops working when the administrator who created it
leaves the organisation or is no longer an administrator of it; another administrator can create a
replacement (rotate it). It can be limited when it is created to some of your clients and to source IP
ranges; a request from another address is refused like an unknown key (exit code 3). Signing in
with `hodeishield login` does not cover a whole portfolio: use the key. Rotate your portfolio keys
before they expire, so scripts do not stop working; a new key and its predecessor both work for up
to 7 days while the old one is in force.

**1. Use the credential as any other key.**

```sh
export HODEISHIELD_API_KEY=hsp_3f2a9c0d1b4e_...   # the portfolio key; keep it in your CI's secret store
```

The key starts with `hsp_`, a 12-character identifier and `_`, then a long secret. The first 16
characters identify the key in the app and in audit entries; the CLI never prints any part of the
key. The same variable takes a tenant API key as before.

**2. List the client tenants it may read.**

```console
$ hodeishield tenants list
SLUG    NAME        ORGANISATION  TYPE    STATUS  LICENCE   ID
acme    Acme S.L.   Acme Group    client  active  in_force  11111111-1111-4111-8111-111111111111
beta    Beta Corp   Beta Group    client  active  grace     22222222-2222-4222-8222-222222222222
```

It takes `--json`, `--csv`, `--page`, `--per-page` and `--all` like any list, and is always sorted
by name: it has no `--sort`, and `--order` has no effect. It includes your
own organisation's tenants (`TYPE` `own` for the internal one) and clients that are inactive or have
no licence in force, which the `STATUS` and `LICENCE` columns tell apart. A key that was limited to
some tenants when it was created lists and reads only those. The list is read from the API each
time: a client added to or removed from your portfolio shows up on the next command.

**3. Select the client a read command reads.** The selection goes with the command and is never
remembered, so a later command cannot read another client by surprise.

```sh
hodeishield --tenant acme vendors list            # one client, by slug or id
hodeishield --all-tenants alerts list --status open
```

- `--tenant <slug|id>` works on every read command (`list`, `get`, `compliance posture`,
  `reports download`). The CLI
  prints `Client tenant: acme (<id>)` on standard error, so a log shows which client was read;
  standard output is exactly what it is without a selection.
- `--all-tenants` works on `list` commands and `compliance controls`. It fetches every page of each
  client (`--per-page` applies, `--page` does not) and adds the tenant to each row: a `TENANT`
  column in the table, and `tenant_id`, `tenant_slug` and `tenant_name` fields in `--json` and
  `--csv`. Clients that are inactive, or whose licence status is `inactive`, are skipped with a
  note on standard error. A client in its grace period is read. A client whose licence status this
  CLI does not know is not read either; it is named on standard error (`licence status … is not
  known to this version; not read`) and the command exits non-zero, so nothing goes missing
  silently. Clients are asked one after the other. In the table, a slug with characters other
  than `a-z`, `0-9` and `-` is followed by the start of the client's id, so look-alike names can be
  told apart; `--json` and `--csv` carry the full values.
- The tenant on a row is the one whose own request returned it. The CLI asks the API about one
  client at a time, and refuses an answer that does not confirm that client.

```sh
hodeishield --all-tenants alerts list --status open --json \
  | jq -r '.[] | [.tenant_slug, .severity, .title] | @tsv'
hodeishield --all-tenants vendors list --criticality critical --csv > critical-vendors.csv
```

**4. When something is not readable.**

- A client that is not in your portfolio (or that you mistyped) fails with `No client tenant … in
  this credential's portfolio.` and exit code 5, before anything is read.
- With `--all-tenants`, a client that cannot be read on its own account (for example its licence is
  not in force, exit code 8) is reported on standard error and skipped; the command prints the
  others and still exits non-zero, so a script does not mistake a partial result for a complete
  one. This is the only signal of a partial result: check the exit code, and read standard error
  for which clients were left out. A client named by both an id and a slug of another client
  (a slug can look like an id) is refused as ambiguous; use the id shown by `tenants list`.
- Without `--tenant` or `--all-tenants`, a portfolio key is refused by the API, and the CLI tells
  you to choose. A single-tenant key or sign-in behaves exactly as before; asking it for a client
  fails with exit code 4 (it lacks the portfolio scope).
- A client you named that is deactivated, or whose licence is not in force, fails with exit code 8.
- A portfolio key is limited to 100 requests per minute, and all the portfolio keys of your
  organisation together to 600 (the API may change these numbers); a client tenant's own limits
  can be lower. The CLI waits out a short `Retry-After` and retries; if the wait is longer, or the
  limit is still exhausted, the command stops with exit code 6 and says which limit it hit
  (`portfolio_key`, `portfolio_org`, `portfolio_tenant` or `tenant`), instead of asking the next
  client. Use `--per-page 200` and narrow with filters to need fewer requests.
- Against an API that does not offer portfolio access yet, `tenants list`, `--tenant` and
  `--all-tenants` fail with `This API does not offer portfolio access yet.` and exit code 7. Nothing
  else changes.

**5. Revoke access.** Revoke the portfolio key in the app, in the MSSP area; it stops working on its
next request. A client leaving your portfolio is dropped from the list on the next command.

### JSON for scripts

`--json` prints the body the API returned, unchanged, including fields newer than your CLI. With
`--all`, it prints a single JSON array of every item:

```sh
hodeishield alerts list --status open --all --json | jq -r '.[] | [.severity, .title] | @tsv'
```

### CSV output

`--csv` prints the items of any `list` command, and of `compliance controls`, as CSV instead of a
table. It works with `--all`, and not with `--json`:

```sh
hodeishield vendors list --all --csv > vendors.csv
```

- The columns are the fields `--json` shows for each item, in the API's order. A nested value (a
  list or an object) is written as compact JSON.
- The file follows RFC 4180: a header row, fields quoted when needed, CRLF line ends. It is UTF-8
  without a byte order mark, which suits scripts; to open it in Excel, use Data → From Text/CSV and
  choose the file origin "65001: Unicode (UTF-8)".
- A text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading `'`,
  so a spreadsheet shows it as text instead of running it as a formula. Numbers are left as they
  are, so `-5` stays a number.
- No items print nothing on standard output; the count and paging notes go to standard error.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error (invalid input, configuration, unexpected answer), or a write that was cancelled at the prompt or refused because of the state of what it changes (an alert already resolved or changed meanwhile, a risk move the lifecycle does not allow, a proposal that expired, was already decided, cannot be decided or whose tenant has actions paused) |
| 2 | Invalid command line, including a write or a decision with no terminal and no `--yes` |
| 3 | Not authenticated: no credential (also when the system keychain cannot be reached in this session, or the opt-in token file is refused as unsafe; `login` and `logout` exit 1 for that), or the API rejected it (`whoami` too, after showing the local details) |
| 4 | The credential lacks the scope the command needs, the tenant's plan does not include the module (or the compliance framework is not enabled), the request comes from an IP address that is not allowed, the tenant's plan does not include API or CLI access, the account must enrol multi-factor authentication in the web app first, an alert or risk write is refused (it was tried with a sign-in instead of an API key, or the key's role or creator may not do it), or a decision is refused (it was tried with an API key, the sign-in was not made with `login --decide` or was confirmed more than 15 minutes ago, the role may not decide it, or it is your own proposal), or `login --decide` was not granted permission to decide |
| 5 | Not found (or not in your organisation) |
| 6 | Rate limit exhausted (the CLI already retried short waits) |
| 7 | The API could not be reached or failed, or does not offer portfolio access yet |
| 8 | The tenant's licence is not in force: a tenant administrator must renew or reactivate it |

Errors go to stderr with a hint and, when the API gave one, a **request id**: quote it when you
contact support. `--verbose` logs each request's method, URL, status and request id to stderr, never
a credential.

## Stability

The CLI follows [Semantic Versioning](https://semver.org/). Its **scripting surface** is what a
script can depend on:

- the command names and flags;
- the field names and types in `--json` and `--csv` output;
- the exit codes 0 to 8 and what each one means (see [Exit codes](#exit-codes));
- what goes to standard output (the data) and to standard error (notes and errors).

While the version is 0.x, a change that breaks the scripting surface only ships in a minor version
(0.2 to 0.3, never 0.2.0 to 0.2.1), and the changelog lists it under **Changed (scripting
surface)**, with what to do about it. Read that heading before you upgrade. Patch releases fix bugs
and do not break the scripting surface. A 1.0 release will be announced in the changelog.

Adding to the scripting surface is not a breaking change: new commands and flags, and new fields in
`--json` output. Giving an existing case a different exit code is a breaking change, even when the
code is new (0.2.0 moved an inactive licence from 4 to 8). Write scripts to ignore the fields they
do not know: `--json` prints the body the API returned, so it can gain fields at any time.

The table output and the messages on standard error are for people and may change in any release.
Scripts should use `--json` or `--csv` for data, and the exit code for what happened, and should not
parse tables or messages.

## Configure

Settings come from, in order: flags, environment variables, the profile in the configuration file,
and the defaults (`https://api.hodeishield.com`, `https://app.hodeishield.com`). The flags are the
global `--profile <NAME>` and `--api-url <URL>`, which apply to one command only.

```sh
hodeishield config show                      # the settings in effect
hodeishield config path                      # where the file is
hodeishield --profile staging config set api_url https://api.example.test
hodeishield config use staging               # make it the default profile
hodeishield config set update_check false    # no new-version notice (global, not per profile)
hodeishield config set token_store plaintext-file   # opt-in token file, see the section on servers
hodeishield --profile default vendors list   # or pick one per command
```

| Variable | Purpose |
|---|---|
| `HODEISHIELD_API_KEY` | Tenant API key, or an MSSP [portfolio key](#several-tenants-mssp) (`hsp_…`); takes precedence over a sign-in |
| `HODEISHIELD_PROFILE` | Profile to use (`--profile` takes precedence) |
| `HODEISHIELD_API_URL` | API base URL (`--api-url` takes precedence) |
| `HODEISHIELD_APP_URL` | App base URL (sign-in) |
| `HODEISHIELD_OAUTH_CLIENT_ID` | OAuth client id used to sign in; takes precedence over `oauth_client_id` in the profile |
| `HODEISHIELD_CONFIG` | Path of the configuration file |
| `HODEISHIELD_TOKEN_STORE` | Where sign-in tokens are kept: `keychain` (the default) or `plaintext-file`, an [opt-in](#servers-containers-and-remote-sessions); takes precedence over `token_store` in the configuration file |
| `HODEISHIELD_NO_UPDATE_CHECK` | Any non-empty value turns off the [new-version notice](#new-version-notice) |

`config set` and `config unset` take `api_url`, `app_url`, `oauth_client_id` and `oauth_scopes`
(per profile), and `update_check` (`true` or `false`) and `token_store` (`keychain` or
`plaintext-file`), which are global.

The configuration file holds URLs and sign-in settings only, never a credential. `update_check` and
`token_store` are global settings, not per profile. An older CLI refuses a configuration file that
contains `token_store`; use the environment variable there. URLs must use HTTPS;
plain HTTP is accepted only for `localhost`.

## New-version notice

On an interactive terminal the CLI tells you, in one line on standard error, when a newer release
exists:

```
A newer version of hodeishield is available: 0.4.0 (you have 0.3.0). See https://github.com/Hodeitek/hodeishield-cli/releases
```

It never updates anything. Privacy, in full:

- **What is sent.** One unauthenticated `GET` to GitHub's public API,
  `https://api.github.com/repos/Hodeitek/hodeishield-cli/releases/latest`, with a 2 second limit.
  Only what HTTP requires goes with it, including `User-Agent: hodeishield-cli/<version>` and
  `Accept`. No API key, token, profile, tenant, command or machine identifier is sent, and nothing
  goes to HodeiShield: GitHub sees your IP address, as it does for any request. Your proxy settings
  apply (see [Networking](#networking-proxies-and-tls-inspection)).
- **When.** At most once every 24 hours, after the command has finished and printed its output.
  The time of the last attempt, and the version it found, are kept in `update-check.json` next to
  the configuration file (see `hodeishield config path`). A failed attempt (offline, timeout,
  GitHub unavailable) is silent, is not repeated before the next day, and never changes a command's
  output or exit code. Add `--verbose` to see why a check failed or was skipped as made less than
  24 hours ago; the other cases below log nothing.
- **Where it is silent.** When standard error is not a terminal, with `--json`, `--csv` and
  `reports download --output -`, for `completions`, when the configuration file cannot be read,
  and whenever the `CI` environment variable is set, to any value. The notice goes to
  standard error, so a terminal on standard error is what decides, not whether standard output is
  piped.
- **Turning it off.** `export HODEISHIELD_NO_UPDATE_CHECK=1`, or once for all profiles
  `hodeishield config set update_check false` (`config unset update_check` restores the default).
  With either, no request is made.

Shell completions: `hodeishield completions bash|zsh|fish|powershell|elvish`.

## Networking: proxies and TLS inspection

The CLI reaches `api.hodeishield.com` (every command) and `app.hodeishield.com` (sign-in) over HTTPS
on port 443. Once a day, from a terminal, it also asks `api.github.com` whether a newer release
exists (see [New-version notice](#new-version-notice); `HODEISHIELD_NO_UPDATE_CHECK=1` turns it
off). Behind a corporate proxy, nothing needs configuring in the CLI itself; it follows the proxy
settings of the machine. Allow these hosts on the proxy.

### Proxy variables

`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` are honoured, and so are their lower-case
forms. Since all traffic is HTTPS, `HTTPS_PROXY` (or `ALL_PROXY`) is the one that matters.

```sh
export HTTPS_PROXY=http://proxy.example.com:3128
export NO_PROXY=localhost,127.0.0.1,.internal.example.com
hodeishield vendors list
```

```powershell
$env:HTTPS_PROXY = "http://proxy.example.com:3128"
$env:NO_PROXY = "localhost,127.0.0.1,.internal.example.com"
hodeishield vendors list
```

- **Precedence.** For each variable, the upper-case name is read first and the lower-case name only
  when the upper-case one is not set (a variable that is set but empty counts as set, so
  `HTTPS_PROXY=` switches the proxy off even if `https_proxy` has a value). `HTTPS_PROXY` wins over
  `ALL_PROXY` for HTTPS requests. `NO_PROXY` always wins: a host it matches is reached directly.
- **`NO_PROXY` syntax.** A comma-separated list of host names, IP addresses and CIDR ranges
  (`192.168.1.0/24`). A name such as `example.com` or `.example.com` matches the domain and its
  subdomains. `*` matches every host. Ports and URL schemes are not part of an entry.
- **Proxy URL.** Use an `http://` URL. A URL without a scheme is read as `http://`. The proxy then
  carries the HTTPS traffic with a `CONNECT` tunnel. SOCKS proxies are not supported.
- **Proxy authentication.** Put the user name and password in the URL:
  `http://user:password@proxy.example.com:3128`. Percent-encode special characters (`@` as `%40`,
  `:` as `%3A`, `/` as `%2F`). Only Basic authentication is supported, not NTLM or Kerberos. A
  password in an environment variable is visible to other processes of the same user, so prefer a
  proxy that accepts the machine without one, or set the variable only for the command that needs it.
- **Operating system settings.** On macOS and Windows the system proxy settings are read as well,
  next to the variables. On Linux only the variables are read.
- **Loopback.** The CLI never uses a proxy when its API or app URL is a loopback address.
- **Sign-in on this machine.** `hodeishield login` waits for the browser on `127.0.0.1`; that
  redirect is made by your browser to the CLI, not by the CLI, so the CLI's proxy settings do not
  apply to it. Your browser's own proxy settings apply to the sign-in page. Where the browser cannot
  reach the machine, use `hodeishield login --device`.

### TLS inspection and corporate CAs

The CLI trusts the operating system's certificate store, not a bundled list. If your organisation
inspects TLS, the proxy presents certificates signed by the organisation's CA, and the CLI accepts
them once that CA is in the store. There is no option to skip certificate verification, and a
custom CA only changes which TLS certificates are trusted; it has no effect on how downloads are
verified (checksums and signatures, see [Verify a download](#verify-a-download)).

Get the CA certificate (PEM or DER) from your IT team, then install it:

- **Windows.** Usually already installed on managed machines (by group policy). To add it by hand,
  from an elevated PowerShell:

  ```powershell
  Import-Certificate -FilePath C:\path\to\corporate-ca.cer -CertStoreLocation Cert:\LocalMachine\Root
  ```

  A CA installed only for the current user (`Cert:\CurrentUser\Root`) is not guaranteed to be used;
  use the machine store.
- **macOS.** Usually already installed by device management. To add it by hand:

  ```sh
  sudo security add-trusted-cert -d -r trustRoot \
    -k /Library/Keychains/System.keychain /path/to/corporate-ca.pem
  ```

- **Linux.** Install it in the system store, which the CLI reads:

  ```sh
  # Debian, Ubuntu (the file must end in .crt)
  sudo cp corporate-ca.pem /usr/local/share/ca-certificates/corporate-ca.crt
  sudo update-ca-certificates

  # Fedora, RHEL and derivatives
  sudo cp corporate-ca.pem /etc/pki/ca-trust/source/anchors/
  sudo update-ca-trust
  ```

  Without administrator rights, set `SSL_CERT_FILE` to a PEM file with the CA certificate (or
  `SSL_CERT_DIR` to a directory of hashed certificates) for the command:
  `SSL_CERT_FILE=$HOME/corporate-ca.pem hodeishield vendors list`. The variable replaces the system
  store for that process, so the file must hold every CA needed, not only the corporate one.
  `SSL_CERT_FILE` and `SSL_CERT_DIR` have no effect on macOS and Windows: add the CA to the system
  store there.

### Check that it works

Add `--verbose`: each API request is logged to standard error with its URL, status, time and request
id, followed by each retry and its reason.

```sh
hodeishield --verbose vendors list
```

A failure to connect ends with exit code 7 and a message that starts with `Could not reach the API:`
(or `Could not reach the app` during sign-in) followed by the cause.

| Message or symptom | Likely cause and fix |
| --- | --- |
| `Could not reach the API: ... invalid peer certificate: UnknownIssuer` | The proxy re-signs HTTPS traffic and its CA is not in the system store. Install the CA as above. |
| `Could not reach the API: ... tunnel error` or `connection refused` | The proxy address in `HTTPS_PROXY` is wrong or the proxy is down. Check the host and port, and that the machine reaches the proxy. |
| `Could not reach the API: ... tunnel error: proxy authentication required` (HTTP 407) | The proxy needs credentials. Put them in the proxy URL (Basic only). |
| The proxy works for other tools but not for the CLI | The tool may read a PAC file or the system settings on Linux, which the CLI does not. Set `HTTPS_PROXY` to the proxy the PAC file selects for `api.hodeishield.com`. |
| Requests go through the proxy that should be bypassed | Add the host to `NO_PROXY`, using the syntax above. |
| Same error with `SSL_CERT_FILE` set on macOS or Windows | Expected: those systems only use their own store. |

A certificate error is not retried successfully by trying again; fix the trust first.

This behaviour is verified in CI on Linux, macOS and Windows against a TLS-inspecting proxy whose CA
is installed in the system store (the `proxy-tls` workflow).

## Repository layout

- `crates/hodeishield-cli` — the `hodeishield` binary.
- `crates/hodeishield-api` — a Rust client for `/v1`, generated from the API's published OpenAPI
  document vendored in [`openapi/v1.json`](openapi/README.md). It ignores fields it does not know, so
  it keeps working as `/v1` grows.
- `xtask` — the generator (`cargo xtask codegen`, and `--check` in CI).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). To report a vulnerability,
use [GitHub private reporting](https://github.com/Hodeitek/hodeishield-cli/security/advisories/new)
or email [security@hodeitek.com](mailto:security@hodeitek.com), never a public issue. Security
advisories are published under
[Security → Advisories](https://github.com/Hodeitek/hodeishield-cli/security/advisories).

From 1.0.0, each major version is supported with security fixes for five years; during 0.x, fixes go
into the latest 0.x release ([Supported versions](SECURITY.md#supported-versions)).
[docs/user-information.md](docs/user-information.md) gathers the manufacturer's contact details, the
support period, secure use, how to update and remove the CLI, and where the SBOM is published.
Releases from 0.4.2 ship a copy as `USER-INFORMATION.md` in their archives and packages.
[docs/technical-documentation.md](docs/technical-documentation.md) is the index of the technical
documentation required by the Cyber Resilience Act.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 Hodeitek S.L.; see
[NOTICE](NOTICE).

HodeiShield® and Hodeitek® are registered trademarks of Hodeitek S.L.; the license grants no rights
to them (Apache-2.0 §6).

## About

HodeiShield is in beta. To request access, visit
[https://hodeishield.com/en/beta](https://hodeishield.com/en/beta) and review the
[beta terms of service](https://hodeishield.com/en/beta/terms).

- [HodeiShield](https://hodeishield.com): the third-party risk, supply-chain security and
  compliance platform that this CLI reads from; sign in at
  [app.hodeishield.com](https://app.hodeishield.com) and create API keys there.
- [Hodeitek](https://hodeitek.com): the company that builds HodeiShield and maintains this CLI.
