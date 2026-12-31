# tachyk OS (Read-Only UKI Appliance)

`tachyk OS` packages the `tachyk` control plane, node agent, and OCI runtime into a single signed UEFI Unified Kernel Image (`tachyk-os-<arch>.efi`) backed by an immutable `composefs` + `EROFS` root filesystem verified with `fs-verity`.

## Architecture

- **Single boot artifact**: kernel (`Linux 6.12+`), hardened kernel command line, `os-release`, and minimal initrd are combined into one PE executable (`.efi`) signed for UEFI Secure Boot.
- **Zero interactive attack surface**: the rootfs contains only `/init` (static C PID 1), `/usr/bin/tachyk` (static Rust binary), `/usr/bin/crun`, CA certificates, and `/etc/sysctl-hardening.conf`. There is no `/bin/sh`, no SSH daemon, no package manager, and no writable rootfs.
- **Immutable rootfs integrity**: `composefs-build.sh` builds a reproducible `EROFS` image and `composefs` metadata store, printing the cryptographic `fs-verity` root digest that `mkuki.sh` binds into the signed UKI command line (`composefs.digest=...`).
- **Kernel hardening**: monolithic kernel (no loadable modules, no `kexec`, no `/dev/mem`), `lockdown=confidentiality`, LSM stack `landlock,lockdown,yama,integrity,bpf`, `io_uring`, `MADV_HUGEPAGE`, eBPF `SOCKMAP`, and strict sysctl defaults applied by PID 1 before `tachyk` starts.
- **Measured Boot**: `mkuki.sh` produces `tachyk-os-<arch>.pcr-manifest.json` with expected TPM 2.0 PCR 7 (Secure Boot policy) and PCR 11 (systemd-stub UKI section chain) digests.

## Comparison vs. Talos Linux

| Dimension | tachyk OS (UKI Appliance) | Talos Linux |
| --- | --- | --- |
| Core control plane | Single Rust binary (`tachyk`, 21.36 MiB for the v0.5.1 Linux x86_64 release, in-memory store + WAL + Raft) | Go Kubernetes stack (`kube-apiserver`, `etcd`, `kube-controller-manager`, `kube-scheduler`, `kubelet`) |
| Rootfs contents | `/init`, `tachyk`, `crun`, CA bundle, sysctl config (zero shell, zero SSH) | `machined`, `containerd`, `runc`, Kubernetes binaries, systemd/udevd helpers (zero shell, zero SSH) |
| Idle memory footprint | ~20 MiB control-plane RSS | ~400-800 MiB control-plane RSS |
| Rootfs verification | `EROFS` + `composefs` + `fs-verity` root digest bound in UKI cmdline | SquashFS + `dm-verity` |
| PID 1 | Minimal static C launcher (`appliance/init.c`, ~25 KiB) | Go `machined` daemon with gRPC API |
| Kernel hardening | Monolithic Linux 6.12+, `lockdown=confidentiality`, `BPF_LSM`, Landlock, `vm.memfd_noexec=2` | Hardened Linux kernel, `lockdown=confidentiality`, KSPP defaults |
| Boot & attestation | Signed PE UKI (`sbsign` / `ukify`) + TPM 2.0 PCR 7/11 manifest | Signed UKI + TPM 2.0 PCR 7/11 disk encryption |

## Files in `appliance/`

- `appliance/kernel.config`: Hardened Linux 6.12+ kernel configuration fragment.
- `appliance/sysctl-hardening.conf`: Runtime sysctl hardening defaults applied directly by PID 1.
- `appliance/init.c`: Minimal static C PID 1 launcher (no shell dependency).
- `appliance/composefs-build.sh`: Reproducible `EROFS` + `composefs` + `fs-verity` rootfs and initrd builder.
- `appliance/mkuki.sh`: Reproducible UKI assembler (`ukify` or `objcopy`), `sbsign` signer, and TPM 2.0 PCR 7/11 manifest generator.
- `appliance/Dockerfile`: Multi-stage reproducible builder image.

## Building tachyk OS

### 1. Build a hardened Linux 6.12+ kernel

On a Linux build host with a Linux 6.12+ source tree:

```bash
cd /path/to/linux-6.12
make defconfig
scripts/kconfig/merge_config.sh -m .config /path/to/tachyk/appliance/kernel.config
make olddefconfig
make -j"$(nproc)" bzImage   # or Image on aarch64
```

### 2. Build the immutable rootfs and UKI with Docker

```bash
# Build the reproducible builder image (compiles static tachyk + static /init + composefs rootfs)
docker build -f appliance/Dockerfile --target uki-builder -t tachyk-os-builder:local .

# Assemble and optionally sign the UKI using your compiled kernel image
mkdir -p appliance/out
docker run --rm \
  -v "$(pwd)/path/to/bzImage:/input/vmlinuz:ro" \
  -v "$(pwd)/appliance/out:/out" \
  tachyk-os-builder:local \
  --kernel /input/vmlinuz \
  --initrd /opt/tachyk/rootfs/initramfs-x86_64.cpio.zst \
  --os-release /opt/tachyk/rootfs/os-release \
  --output-dir /out \
  --arch x86_64
```

### 3. Native Linux workstation build

```bash
cargo build --release --locked --target x86_64-unknown-linux-musl -p tachyk-cli --bin tachyk

./appliance/composefs-build.sh \
  --tachyk-bin target/x86_64-unknown-linux-musl/release/tachyk \
  --crun-bin /usr/bin/crun \
  --output-dir appliance/out \
  --arch x86_64

./appliance/mkuki.sh \
  --kernel /path/to/bzImage \
  --initrd appliance/out/initramfs-x86_64.cpio.zst \
  --output-dir appliance/out \
  --arch x86_64 \
  --sign-key /path/to/db.key \
  --sign-cert /path/to/db.crt
```

Artifacts written to `appliance/out/`:

- `tachyk-os-x86_64.efi` (signed UEFI Unified Kernel Image)
- `tachyk-os-x86_64.efi.sha256`
- `tachyk-os-x86_64.pcr-manifest.json` (TPM 2.0 PCR 7/11 manifest)
- `rootfs-x86_64.erofs`, `composefs-x86_64.erofs`, `composefs.digest`, `rootfs-manifest-x86_64.json`

## Booting in QEMU with UEFI (OVMF) and TPM 2.0

Create a small FAT32 EFI System Partition containing the UKI at `\EFI\BOOT\BOOTX64.EFI`:

```bash
mkdir -p /tmp/tachyk-esp/EFI/BOOT
cp appliance/out/tachyk-os-x86_64.efi /tmp/tachyk-esp/EFI/BOOT/BOOTX64.EFI

# Optional: start a software TPM 2.0 emulator for PCR verification
mkdir -p /tmp/tachyk-swtpm
swtpm socket --tpmstate dir=/tmp/tachyk-swtpm \
  --ctrl type=unixio,path=/tmp/tachyk-swtpm/swtpm-sock \
  --tpm2 --daemon

# Boot with OVMF UEFI firmware and serial console
qemu-system-x86_64 \
  -machine q35,accel=kvm \
  -cpu host -smp 2 -m 1024 \
  -nographic \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,file=/tmp/OVMF_VARS_4M.fd \
  -drive format=raw,file=fat:rw:/tmp/tachyk-esp \
  -chardev socket,id=chrtpm,path=/tmp/tachyk-swtpm/swtpm-sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0 \
  -netdev user,id=net0,hostfwd=tcp::6443-:6443,hostfwd=tcp::7443-:7443 \
  -device virtio-net-pci,netdev=net0
```

Pass custom node parameters via `--extra-cmdline` when building the UKI (for example, `tachyk.hostname=node-1 tachyk.data=/dev/vda tachyk.node_id=1 tachyk.raft_addr=10.0.0.1:7501`).

For a multi-member Raft cluster, set `tachyk.peers` on the kernel command line and provision `pki/server.crt`, `pki/server.key`, and `pki/ca.crt` on the persistent data volume under `/var/lib/tachyk`. The launcher passes these files to `tachyk serve`, and Raft peers communicate over mutual TLS. If the certificates are missing, the clustered server does not start.

## Secure Boot & TPM 2.0 PCR Verification

1. **Verify the PE Authenticode signature before deployment:**

```bash
sbverify --cert /path/to/db.crt appliance/out/tachyk-os-x86_64.efi
sha256sum -c appliance/out/tachyk-os-x86_64.efi.sha256
```

2. **Inspect expected PCR 7 and PCR 11 measurements:**

```bash
jq '.pcr_measurements' appliance/out/tachyk-os-x86_64.pcr-manifest.json
```

3. **Compare against live hardware TPM 2.0 registers (or remote attestation quote):**

```bash
# Expected PCR 11 SHA-256 digest from manifest:
EXPECTED_PCR11="$(jq -r '.pcr_measurements.pcr11.expected_digest' appliance/out/tachyk-os-x86_64.pcr-manifest.json)"

# Read PCR 7 (Secure Boot state) and PCR 11 (UKI section chain) from TPM 2.0:
tpm2_pcrread sha256:7,11
```

PCR 7 locks down the UEFI Secure Boot database (`PK`, `KEK`, `db`, `dbx`) and confirms the image was verified by the enrolled signing certificate (`db_signer_sha256`). PCR 11 confirms that the exact `.linux`, `.osrel`, `.cmdline` (including `composefs.digest`), `.initrd`, and `.uname` sections measured by `systemd-stub` match the build manifest.
