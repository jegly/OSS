"""Turn a selection of flags into file contents and commands.

Shared by the GUI (to build the review diff) and by the helper (to do the actual
writing), so both are guaranteed to agree about what Apply means. Stdlib only.

A *selection* is ``{flag_id: value}``. A flag absent from the selection is not
set; when a section ends up with no selected flags its drop-in is **removed**,
which is exactly the "undo is file deletion" model of §8.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from . import distro, probe
from .catalogue import Catalogue, Flag, Section

from . import branding

BANNER = branding.DROPIN

#: For targets that are pre-existing system files rather than drop-ins we own.
#: Deleting one of these does not revert anything — restoring the .bak does.
IN_PLACE_BANNER = branding.IN_PLACE

#: Commands the helper is allowed to run. Anything else is rejected, so a
#: tampered payload cannot turn the helper into a shell.
ALLOWED_COMMANDS = frozenset(
    {
        "/usr/sbin/sysctl",
        "/usr/sbin/depmod",
        "/usr/sbin/update-grub",
        "/usr/sbin/update-initramfs",
        # Non-Debian equivalents of the two above, substituted per family by
        # ossgui.distro. The helper compiles its allowlist from this set, so a
        # command missing here is refused no matter which family selects it.
        "/usr/bin/grub-mkconfig",
        "/usr/sbin/grub2-mkconfig",
        "/usr/bin/mkinitcpio",
        "/usr/bin/dracut",
        "/usr/bin/systemctl",
        "/usr/sbin/ufw",
        "/usr/sbin/sshd",
        "/usr/sbin/visudo",
        "/usr/sbin/auditctl",
        "/usr/sbin/augenrules",
        "/usr/bin/mount",
        "/usr/bin/update-desktop-database",
        "/usr/sbin/apparmor_parser",
        "/usr/sbin/aa-status",
        "/usr/bin/snap",
        "/usr/bin/apt-get",
        "/usr/bin/dpkg-statoverride",
        "/usr/bin/chattr",
        "/usr/sbin/userdel",
        "/usr/sbin/groupdel",
        "/usr/bin/gpasswd",
    }
)


class RenderError(Exception):
    """A selection we refuse to turn into file content."""


@dataclass
class FileWrite:
    """One target file to create or replace."""

    path: str
    content: str
    mode: int = 0o644
    #: In-place edit of a pre-existing file — the helper keeps a .bak forever.
    in_place: bool = False
    section: str = ""


@dataclass
class FileRemove:
    """A drop-in to delete because its section has nothing selected."""

    path: str
    section: str = ""


@dataclass
class Command:
    """A post-write command. ``user`` commands run unprivileged, in the GUI."""

    argv: tuple[str, ...]
    why: str = ""
    user: bool = False
    #: True when this command *is* the change rather than a reload of files
    #: that carry it. Rollback re-runs reloads over the restored files, which
    #: is how a deleted drop-in takes effect — but re-running a mutation would
    #: apply it a second time instead of undoing it. `systemctl mask --now` is
    #: the case that matters: it has no file behind it, so a rollback that
    #: replayed it would leave the service masked and stopped while reporting
    #: the transaction as reverted.
    mutates: bool = False

    def __str__(self) -> str:
        return shlex.join(self.argv)


@dataclass
class Plan:
    """Everything one Apply transaction will do."""

    writes: list[FileWrite] = field(default_factory=list)
    removes: list[FileRemove] = field(default_factory=list)
    commands: list[Command] = field(default_factory=list)
    user_commands: list[Command] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (self.writes or self.removes or self.commands or self.user_commands)

    def touched_paths(self) -> list[str]:
        """Files this transaction writes — the scope for an AIDE update (§4.24.6)."""
        return [w.path for w in self.writes] + [r.path for r in self.removes]


def section_skip_reason(section: Section) -> str:
    """Why this section is not applied here, or "" when it is.

    One source of truth for the two conditions that make a section a no-op on
    this machine, because render() and apply.read_back() must agree about it.
    When they disagreed, the plan quietly skipped the section and the read-back
    then verified its flags anyway and reported every one of them as "did not
    take" — which reads as 26 failures when in fact nothing was attempted.
    """
    if section.requires_pkg and not probe.package_present(section.requires_pkg):
        return (
            f"{section.requires_pkg} is not installed, so nothing on this "
            f"system reads {section.target or 'this section’s files'}"
        )
    if not distro.section_supported(section):
        return (
            f"this section only applies on "
            f"{', '.join(section.families)}, and this is "
            f"{probe.detect_family()}"
        )
    return ""


def _selected(section: Section, selection: dict[str, str]) -> list[tuple[Flag, str]]:
    """Selected flags for this section, minus any that do not apply here.

    A flag scoped to another family is dropped rather than rendered: writing it
    would put a line in a file about something this system does not have, and
    for the services section it would mask a unit name that does not exist —
    which systemd accepts silently.
    """
    return [
        (f, selection[f.id])
        for f in section.flags
        if f.id in selection and distro.flag_supported(f)
    ]


# --------------------------------------------------------------------------- #
# Per-syntax body renderers. Each returns the file body without the banner.
# --------------------------------------------------------------------------- #


def _body_keyval(pairs: list[tuple[Flag, str]]) -> str:
    # kernel.modules_disabled has to be the last line in the file: once it is set,
    # `sysctl --system` can no longer load anything a later key needs (§4.1).
    ordered = sorted(pairs, key=lambda pair: pair[0].apply_last)
    return "".join(f"{flag.key} = {value}\n" for flag, value in ordered)


def _body_ini(pairs: list[tuple[Flag, str]], default_header: str) -> str:
    """Grouped ``[Header]`` / ``Key=value`` blocks.

    One file can carry several headers — NetworkManager needs ``[device]`` and
    ``[connection]`` side by side — so keys are bucketed by their own header,
    in first-appearance order.
    """
    buckets: dict[str, list[str]] = {}
    for flag, value in pairs:
        header = flag.ini_section or default_header
        buckets.setdefault(header, []).append(f"{flag.key}={value}\n")
    out = []
    for header, lines in buckets.items():
        if header:
            out.append(f"[{header}]\n")
        out.extend(lines)
        out.append("\n")
    return "".join(out).rstrip("\n") + "\n"


def _body_sshd(pairs: list[tuple[Flag, str]]) -> str:
    return "".join(f"{flag.key} {value}\n" for flag, value in pairs)


def _body_sudoers(pairs: list[tuple[Flag, str]]) -> str:
    lines = []
    for flag, value in pairs:
        # A bare directive (use_pty, !visiblepw) carries its whole text in `key`
        # and an empty `value`; everything else is key=value.
        lines.append(f"Defaults {flag.key}\n" if value == "" else f"Defaults {flag.key}={value}\n")
    return "".join(lines)


def _body_apt(pairs: list[tuple[Flag, str]]) -> str:
    lines = []
    for flag, value in pairs:
        # A brace-delimited value is an apt list and must not be quoted.
        rendered = value if value.startswith("{") else f'"{value}"'
        lines.append(f"{flag.key} {rendered};\n")
    return "".join(lines)


def _body_modprobe(pairs: list[tuple[Flag, str]]) -> str:
    lines = []
    for flag, value in pairs:
        if value != "1":
            continue
        module = flag.key
        lines.append(f"blacklist {module}\n")
        # /bin/false, never /bin/true: it fails loudly instead of pretending to
        # have loaded the module (§4.5).
        lines.append(f"install {module} /bin/false\n")
        for extra in flag.extra:
            lines.append(f"{extra}\n")
    return "".join(lines)


def _body_grub(pairs: list[tuple[Flag, str]]) -> str:
    params: list[str] = []
    assignments: list[str] = []
    for flag, value in pairs:
        if flag.key.startswith("GRUB_"):
            assignments.append(f"{flag.key}={value}\n")
        elif value == "":
            params.append(flag.key)
        else:
            params.append(f"{flag.key}={value}")
    body = ""
    if params:
        body += (
            'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT '
            + " ".join(params)
            + '"\n'
        )
    return body + "".join(assignments)


#: A ``GRUB_*`` assignment in /etc/default/grub. The value is captured raw so a
#: line we do not manage — GRUB_DISTRIBUTOR is a backtick command substitution —
#: is passed through byte for byte rather than reparsed and re-quoted.
_GRUB_ASSIGN = re.compile(r"^\s*(GRUB_[A-Z0-9_]+)\s*=(.*)$")

#: The variable kernel tokens are merged into. GRUB_CMDLINE_LINUX would cover
#: recovery entries as well, but the stock file puts boot flags here and this is
#: the line a user reads to check what is set.
_CMDLINE_VAR = "GRUB_CMDLINE_LINUX_DEFAULT"

#: Where releases up to 0.1.1 wrote the grub section. grub-mkconfig sources
#: /etc/default/grub.d/*.cfg *after* /etc/default/grub, so a leftover from an
#: older version silently overrides everything merged into the real file — the
#: exact failure this app exists to surface. It is removed on the next apply.
LEGACY_GRUB_DROPIN = "/etc/default/grub.d/99-oss.cfg"


def _strip_banner(content: str) -> str:
    """Remove a banner we wrote on an earlier run.

    Without this the banner is prepended again on every apply and the file grows
    a fresh copy of the ASCII art each time.
    """
    for banner in (IN_PLACE_BANNER, BANNER):
        if content.startswith(banner):
            return content[len(banner):]
    return content


def _split_cmdline(value: str) -> list[str]:
    """Kernel tokens from a ``GRUB_CMDLINE_*`` value.

    The whole value is conventionally one quoted shell word whose *contents* are
    the space-separated tokens, so shlex would hand back a single token 900
    characters long. Unwrap the quotes and split the inside instead.

    A token carrying its own quoted space — ``acpi_osi="!Windows 2020"`` — splits
    in two here. That is vanishingly rare in a boot cmdline and the alternative
    is a shell parser we would have to keep honest against grub's own.
    """
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value.split()


def _body_grub_inplace(
    pairs: list[tuple[Flag, str]],
    owning: list[Flag],
    current: str,
    adopting: bool = False,
) -> str:
    """Merge the selection into an existing ``/etc/default/grub``.

    Only the lines OSS manages are rewritten: the cmdline variable, and any
    ``GRUB_*`` key that is itself a flag. Everything else — comments, blank
    lines, GRUB_DISTRIBUTOR's command substitution — is passed through untouched,
    because this file belongs to the distribution and the user, not to us.

    Within the cmdline, every token whose key we manage is dropped before the
    selected ones are appended. So unticking a flag removes its token, and a key
    that was set twice by hand collapses to the single value now selected.
    Tokens we do not manage (``quiet``, ``splash``, anything hand-added) keep
    their order at the front.

    *adopting* is True the first time OSS touches a file somebody else wrote.
    Nothing has been ticked yet at that point, so "not selected" cannot mean
    "the user turned it off": a hand-hardened command line would have every
    parameter OSS knows about — lockdown, module.sig_enforce, mitigations —
    silently removed by the first Apply of an unrelated flag. When adopting, an
    existing managed token is therefore kept unless the selection sets that same
    key to a new value. Once the file carries our banner, unticking removes.

    A managed ``GRUB_*`` variable that is *not* selected is left exactly as it
    was rather than deleted: the distribution ships GRUB_TIMEOUT and friends, and
    removing a stock line is not what unticking a flag should mean. Restoring the
    .bak is the documented undo for an in-place target.
    """
    managed_tokens = {f.key for f in owning if not f.key.startswith("GRUB_")}
    wanted_keys = {f.key for f, _ in pairs}
    if adopting:
        managed_tokens &= wanted_keys
    managed_vars = {f.key for f in owning if f.key.startswith("GRUB_")}

    wanted_tokens: list[str] = []
    wanted_vars: dict[str, str] = {}
    for flag, value in pairs:
        if flag.key.startswith("GRUB_"):
            wanted_vars[flag.key] = value
        else:
            wanted_tokens.append(flag.key if value == "" else f"{flag.key}={value}")

    out: list[str] = []
    seen_cmdline = False
    seen_vars: set[str] = set()

    for line in _strip_banner(current).splitlines(keepends=True):
        match = _GRUB_ASSIGN.match(line)
        name = match.group(1) if match else None

        if name == _CMDLINE_VAR:
            if seen_cmdline:
                # A second assignment would silently override the merged one.
                continue
            seen_cmdline = True
            kept = [
                token
                for token in _split_cmdline(match.group(2))
                # `$GRUB_CMDLINE_LINUX_DEFAULT` is the drop-in's self-reference,
                # meaningless once the value lives in this file.
                if not token.startswith("$")
                and token.partition("=")[0] not in managed_tokens
            ]
            out.append(f'{_CMDLINE_VAR}="{" ".join(kept + wanted_tokens)}"\n')
            continue

        if name in managed_vars and name in wanted_vars:
            if name in seen_vars:
                continue
            seen_vars.add(name)
            out.append(f"{name}={wanted_vars[name]}\n")
            continue

        out.append(line)

    missing_vars = [(k, v) for k, v in wanted_vars.items() if k not in seen_vars]
    if not seen_cmdline and wanted_tokens:
        missing_vars.insert(0, (_CMDLINE_VAR, '"' + " ".join(wanted_tokens) + '"'))
    if missing_vars:
        if out and not out[-1].endswith("\n"):
            out.append("\n")
        out.append("\n# --- oss ---\n")
        out.extend(f"{key}={value}\n" for key, value in missing_vars)
    return "".join(out)


def _body_auditd(pairs: list[tuple[Flag, str]]) -> str:
    # `-e 2` makes the rule set immutable, so it has to be the last line — every
    # rule after it would be rejected (§4.14).
    lines = []
    for flag, value in sorted(pairs, key=lambda pair: pair[0].apply_last):
        if value != "1":
            continue
        lines.append(f"{flag.key}\n")
        for extra in flag.extra:
            lines.append(f"{extra}\n")
    return "".join(lines)


_LOGINDEF_KEY = re.compile(r"^\s*#?\s*([A-Z_]+)\b")


def _body_logindefs(pairs: list[tuple[Flag, str]], current: str) -> str:
    """Rewrite ``/etc/login.defs`` in place: replace managed keys, append the rest.

    login.defs has no drop-in directory, so this is a real in-place edit. Existing
    lines are rewritten where possible so the file keeps its comments and order.
    """
    wanted = {flag.key: value for flag, value in pairs}
    out: list[str] = []
    seen: set[str] = set()
    for line in current.splitlines(keepends=True):
        match = _LOGINDEF_KEY.match(line)
        key = match.group(1) if match else None
        if key in wanted and not line.lstrip().startswith("#"):
            if key not in seen:
                seen.add(key)
                # Leave the line exactly as it is when it already says what we
                # want. Rewriting `KEY value` as `KEY\tvalue` is a diff that
                # changes nothing, and it makes the review claim the file is
                # being modified when it is not.
                existing = line.split(None, 1)
                already = len(existing) > 1 and existing[1].strip() == wanted[key]
                out.append(line if already else f"{key}\t{wanted[key]}\n")
            continue  # drop duplicate assignments of a managed key
        out.append(line)
    missing = [(k, v) for k, v in wanted.items() if k not in seen]
    if missing:
        if out and not out[-1].endswith("\n"):
            out.append("\n")
        out.append("\n# --- oss ---\n")
        out.extend(f"{key}\t{value}\n" for key, value in missing)
    return "".join(out)


def _service_commands(pairs: list[tuple[Flag, str]]) -> list[Command]:
    cmds = []
    for flag, value in pairs:
        if value not in ("mask", "disable"):
            continue
        # Through resolve_command for the unit name: Debian calls these
        # smbd/nmbd/rsync where everyone else uses the upstream smb/nmb/rsyncd.
        # Masking a name that does not exist quietly succeeds — systemd just
        # links it to /dev/null — so getting this wrong leaves Samba answering
        # on the network while the app reports the unit as masked.
        argv = distro.resolve_command(("/usr/bin/systemctl", value, "--now", flag.key))
        cmds.append(Command(argv, f"{value} {argv[-1]}", mutates=True))
    return cmds


def _gsettings_commands(pairs: list[tuple[Flag, str]]) -> list[Command]:
    # gsettings writes the *user's* dconf database, so these must not run as root.
    cmds = []
    for flag, value in pairs:
        schema, _, key = flag.key.rpartition(" ")
        if not schema:
            raise RenderError(f"gsettings flag {flag.id!r} needs 'schema key' in key")
        cmds.append(
            Command(
                ("/usr/bin/gsettings", "set", schema, key, value),
                f"{schema} {key} = {value}",
                user=True,
            )
        )
    return cmds


#: The ibus steps, in order. Each is wrapped so a step that has nothing to do —
#: no daemon running, im-config not installed on this distribution — is not
#: reported as a failure.
IBUS_OFF_UNIT = "org.freedesktop.IBus.session.GNOME.service"


def _usercmd_commands(pairs: list[tuple[Flag, str]]) -> list[Command]:
    cmds = []
    for flag, value in pairs:
        if flag.key != "ibus" or value != "off":
            raise RenderError(f"unknown per-user command flag {flag.id!r}")
        cmds.extend(
            [
                Command(
                    ("/bin/sh", "-c", "pkill -x ibus-daemon || true"),
                    "stop ibus-daemon",
                    user=True,
                ),
                Command(
                    ("/bin/sh", "-c",
                     "if command -v im-config >/dev/null 2>&1; "
                     "then im-config -n none; fi"),
                    "im-config -n none",
                    user=True,
                ),
                Command(
                    ("/usr/bin/systemctl", "--user", "mask", IBUS_OFF_UNIT),
                    f"mask {IBUS_OFF_UNIT} (user)",
                    user=True,
                ),
            ]
        )
    return cmds


# --------------------------------------------------------------------------- #


def render_section(
    section: Section,
    selection: dict[str, str],
    current: dict[str, str] | None = None,
) -> Plan:
    """Build the plan for one section.

    A section normally writes one drop-in, but a flag may override the target
    (``pam`` writes pwquality.conf, faillock.conf and login.defs), so the work is
    bucketed by resolved target file.

    *current* maps target path to its existing content, required for in-place
    targets (login.defs) and ignored otherwise.
    """
    current = current or {}
    plan = Plan()
    all_pairs = _selected(section, selection)

    if section.syntax == "services":
        plan.commands.extend(_service_commands(all_pairs))
        return plan
    if section.syntax == "gsettings":
        plan.user_commands.extend(_gsettings_commands(all_pairs))
        return plan
    if section.syntax == "usercmd":
        plan.user_commands.extend(_usercmd_commands(all_pairs))
        return plan
    if section.syntax == "special":
        # ufw / fstab / permissions / usb carry their own payload types; they are
        # planned by their own modules, not from the flag selection alone.
        return plan

    touched = False
    for target in section.targets():
        pairs = [(f, v) for f, v in all_pairs if section.target_for(f) == target]

        # Work out what kind of file this is from *every* flag that targets it,
        # not just the selected ones. With nothing selected there are no pairs to
        # consult, and treating a pre-existing system file as a drop-in we own
        # meant proposing to delete it — /etc/security/faillock.conf is shipped by
        # the pam package, not by us.
        owning = [f for f in section.flags if section.target_for(f) == target]
        syntax = section.syntax_for(owning[0]) if owning else section.syntax
        in_place = section.in_place or any(f.in_place for f in owning)

        if syntax == "grub" and in_place:
            existing = current.get(target, "")
            if Path(LEGACY_GRUB_DROPIN).exists():
                plan.removes.append(
                    FileRemove(path=LEGACY_GRUB_DROPIN, section=section.id)
                )
                touched = True
            if not pairs and not probe.is_ours(existing):
                # Nothing selected and we have never written this file: leave the
                # distribution's own grub defaults exactly as they are.
                continue
            content = IN_PLACE_BANNER + _body_grub_inplace(
                pairs, owning, existing, adopting=not probe.is_ours(existing)
            )
            if content != existing:
                plan.writes.append(
                    FileWrite(
                        path=target, content=content, in_place=True, section=section.id
                    )
                )
                touched = True
            continue

        if syntax == "logindefs":
            if not pairs:
                continue  # nothing selected: leave the system file alone
            if target not in current:
                raise RenderError(f"in-place target {target} needs its current content")
            # The banner is what probe.is_ours() looks for, and this branch was
            # the one write path that never added it. Without it on_disk_value()
            # refuses to read an in-place file back, so every login.defs flag
            # reported "not set by us" immediately after being written — the app
            # could not see its own edit. _strip_banner keeps it to one copy
            # rather than prepending a fresh one on every apply.
            content = IN_PLACE_BANNER + _body_logindefs(
                pairs, _strip_banner(current[target])
            )
            if content != current[target]:
                plan.writes.append(
                    FileWrite(
                        path=target, content=content, in_place=True, section=section.id
                    )
                )
                touched = True
            continue

        if not pairs:
            # Nothing selected. Only a file we actually own gets deleted, and only
            # if it is there — otherwise a plain Apply would try to remove every
            # drop-in the app has never written.
            if target in current and not in_place:
                plan.removes.append(FileRemove(path=target, section=section.id))
                touched = True
            continue

        if syntax == "keyval":
            body = _body_keyval(pairs)
        elif syntax == "ini":
            body = _body_ini(pairs, section.ini_section)
        elif syntax == "sshd":
            body = _body_sshd(pairs)
        elif syntax == "sudoers":
            body = _body_sudoers(pairs)
        elif syntax == "apt":
            body = _body_apt(pairs)
        elif syntax == "modprobe":
            body = _body_modprobe(pairs)
        elif syntax == "grub":
            body = _body_grub(pairs)
        elif syntax == "auditd":
            body = _body_auditd(pairs)
        else:  # pragma: no cover - guarded by SYNTAXES on load
            raise RenderError(f"no renderer for syntax {syntax!r}")

        mode = 0o440 if syntax == "sudoers" else 0o644
        content = (IN_PLACE_BANNER if in_place else BANNER) + body
        if content != current.get(target):
            plan.writes.append(
                FileWrite(
                    path=target,
                    content=content,
                    mode=mode,
                    in_place=in_place,
                    section=section.id,
                )
            )
            touched = True

    if touched:
        # Reverting needs the reload too — a deleted sysctl drop-in changes
        # nothing live until `sysctl --system` runs.
        plan.commands.extend(
            Command(distro.resolve_command(cmd), f"reload {section.id}")
            for cmd in section.reload
        )
    return plan


def render(
    catalogue: Catalogue,
    selection: dict[str, str],
    current: dict[str, str] | None = None,
    sections: list[str] | None = None,
) -> Plan:
    """Build the full plan for a selection across every section.

    *current* maps target path to existing content, for in-place sections.
    *sections* limits the plan to those section ids (used by per-section undo).
    """
    current = current or {}
    plan = Plan()
    for section in catalogue.sections:
        if sections is not None and section.id not in sections:
            continue
        if section_skip_reason(section):
            # Either the tool that reads these files is not installed — writing
            # anyway would fail the reload and take the whole transaction with
            # it — or nothing on this family reads them at all.
            continue
        sub = render_section(section, selection, current)
        plan.writes.extend(sub.writes)
        plan.removes.extend(sub.removes)
        plan.commands.extend(sub.commands)
        plan.user_commands.extend(sub.user_commands)

    plan.commands = _dedupe_commands(plan.commands)
    plan.user_commands = _dedupe_commands(plan.user_commands)
    return plan


def _dedupe_commands(commands: list[Command]) -> list[Command]:
    """Collapse repeats (many sections share ``systemctl daemon-reload``)."""
    seen: set[tuple[str, ...]] = set()
    out: list[Command] = []
    for command in commands:
        if command.argv in seen:
            continue
        seen.add(command.argv)
        out.append(command)
    return out


def validate_commands(plan: Plan) -> list[str]:
    """Reject any command outside the allowlist. Returns a list of problems."""
    problems = []
    for command in plan.commands:
        if not command.argv:
            problems.append("empty command")
        elif command.argv[0] not in ALLOWED_COMMANDS:
            problems.append(f"command not allowed: {command.argv[0]}")
    return problems
