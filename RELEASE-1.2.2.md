# OSS 1.2.2

**27 sections · 699 settings · 345 tests**

## Fixed

- **First Apply no longer strips a hand-hardened GRUB command line.** On a file
  OSS had never written, every parameter the catalogue knows about that was not
  ticked was removed — `lockdown`, `module.sig_enforce`, `nosmt`, `mitigations`
  and the rest. A first Apply now keeps existing parameters; unticking removes
  them only once OSS owns the file.
- **A failed Apply now restores live sysctl values.** `sysctl --system` sets keys
  as it goes; rollback restored the files but left already-set keys changed until
  reboot, so "the system is as it was" was untrue.
- **"No UTS namespaces" is rated breaking and kept out of every preset.** At 0 it
  stops polkit's password helper from starting, so no authentication prompt
  appears and Apply hangs on "Waiting for authentication".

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
