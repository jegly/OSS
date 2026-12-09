# OSS 1.2.0

**27 sections · 699 settings · 345 tests**

## Fixed

- **Desktop and Telemetry settings that "did not apply".** Two bugs. The root
  helper re-read gsettings with no session bus and marked every desktop flag as
  failed; and numeric keys read back as `uint32 300` against the catalogue's
  `300`, so they never counted as applied. Desktop flags are now verified in your
  own session after they run.
- **"Apply failed … Invalid argument" on `net.core.bpf_jit_enable`.** Kernels
  built with `CONFIG_BPF_JIT_ALWAYS_ON` reject `0`. The setting is now marked
  unavailable there instead of aborting the whole apply.

## Added

- **USB port blocking.** Block or unblock data per physical port (charging is
  unaffected). Ports and their USB 2 / SuperSpeed names are detected from sysfs,
  with a fallback when the Type-C, UCSI or Thunderbolt drivers are blacklisted.
  Warns before cutting off a network adapter or input device.
- **Disable ibus** (Desktop → input).
- **New flags:** `kernel.kexec_load_limit_reboot`, `kernel.kexec_load_limit_panic`,
  `abi.vsyscall32`, strict `nf_conntrack_tcp_loose`, `vdso32=0`,
  `proc_mem.force_override=never`, `cgroup_no_v1=all`.

## Notes

- If an apply fails with `Operation not permitted` on a file in `/etc`, a
  directory is probably immutable (`chattr +i`). Unlock it first.
