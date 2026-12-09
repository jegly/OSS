"""The main window — header, sidebar, card grid, footer.

Follows GUI_MOCKUP.html: preset picker and "N changed" counter in the header,
sections grouped under System/Network/Access/Monitoring/Desktop in the sidebar
with per-section badges, filter chips under the header, a grid of toggle cards,
the in-section navigation strip at the bottom of the grid, and a sticky footer
with the "asks for password" lock hint beside Review and Apply.
"""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from .. import presets as presets_module  # noqa: E402
from .. import apparmor as apparmor_module  # noqa: E402
from .. import distro, probe, settings as settings_module, ufw as ufw_module  # noqa: E402

from ..catalogue import Catalogue, Section  # noqa: E402
from ..probe import State  # noqa: E402
from ..staging import Staging  # noqa: E402
from .cards import FlagCard, GroupHeader  # noqa: E402

DASHBOARD = "__dashboard__"
OVERVIEW = "__overview__"

#: Sidebar badge glyphs, matching the mockup's amber ◐ / red ◍.
BADGE_REBOOT = "◐"
BADGE_DRIFT = "◍"

FILTERS = [
    ("changed", "Only flags you have changed"),
    ("in effect", "Already in effect on this machine, however it got that way"),
    ("drift", "Live value disagrees with our file"),
    ("needs reboot", "Takes effect after a reboot"),
    ("one-way", "Cannot be undone once applied"),
    ("not applied", "Not currently in effect"),
    ("hide risky", "Hide anything that can break something"),
]


class MainWindow(Adw.ApplicationWindow):
    """Everything the user sees, minus the dialogs."""

    __gtype_name__ = "OssMainWindow"

    def __init__(
        self,
        application: Adw.Application,
        catalogue: Catalogue,
        facts: probe.SystemFacts,
        staging: Staging,
        style_manager,
        app_settings,
    ) -> None:
        super().__init__(application=application, title="Hardening settings")
        self.catalogue = catalogue
        self.facts = facts
        self.staging = staging
        self.style_manager = style_manager
        self.app_settings = app_settings

        # Firewall state is edited directly rather than through the flag
        # catalogue: a rule list is not a set of toggles.
        self.firewall = ufw_module.read_unprivileged()
        self.firewall_baseline = self.firewall.copy()
        self.firewall_dirty = False
        #: unit name -> mask|disable|enable|unmask, for units outside the catalogue.
        self.unit_changes: dict[str, str] = {}
        #: AppArmor profile -> enforce|complain|disable.
        self.apparmor = apparmor_module.read_unprivileged()
        self.apparmor_changes: dict[str, str] = {}
        #: Last integrity result, so the page survives a rebuild.
        self.integrity_result: dict = {}
        #: unit -> list of sandbox directive keys.
        self.sandbox_changes: dict[str, list[str]] = {}
        #: path -> {"mode", "owner", "group"}.
        self.permission_changes: dict[str, dict] = {}
        #: mount point -> list of options.
        self.fstab_changes: dict[str, list[str]] = {}
        #: {"username", "hash"} or {"remove": True}.
        self.bootloader_change: dict = {}
        #: The staged USBGuard policy.
        self.usb_change: dict = {}
        #: Port key ("1-2,4-1") -> True to block its data, False to unblock.
        self.usb_port_changes: dict[str, bool] = {}
        #: Names rules.conf blocks right now; None until read (root-only file).
        self.usb_ports_blocked: set[str] | None = None
        #: "snap:plug" -> connect|disconnect.
        self.snap_changes: dict[str, str] = {}
        #: Kernel modules staged for blacklisting by the debloat browser. Kept
        #: apart from the curated modprobe flags: those are catalogue ids a
        #: preset can carry, these are free-form names off the running kernel.
        self.module_blacklist: set[str] = set()
        #: Package names selected for removal, and apt's answer about them.
        self.package_removals: set[str] = set()
        self.package_cascade = None
        #: path -> {"mode","owner","group","durable","immutable"} for any path.
        self.filemode_changes: dict[str, dict] = {}
        #: Usernames and group names staged for deletion.
        self.account_delete_users: set[str] = set()
        self.account_delete_groups: set[str] = set()
        #: Whether a deleted user's home directory goes with them.
        self.account_remove_home: bool = False
        #: username -> set of group names to drop membership of, short of deletion.
        self.account_remove_member: dict[str, set[str]] = {}

        self.states = probe.all_states(catalogue, facts, staging.selection)
        self.unaffected = probe.unaffected_mitigations(catalogue, facts)
        self.current_section = OVERVIEW
        self.search_text = ""
        self.active_filters: set[str] = set()
        self._cards: list[FlagCard] = []
        self._group_headers: list[GroupHeader] = []
        self._flows: list[Gtk.FlowBox] = []
        self._sidebar_rows: dict[str, Gtk.Box] = {}
        self._columns = 0

        self.set_default_size(1100, 760)
        self._build()

        self.staging.connect(self._on_staging_changed)
        self._show_section(DASHBOARD)

        # GtkWidget has no notifiable width, so the reflow is driven from the
        # window's own size properties plus a re-check once it is first mapped.
        for prop in ("default-width", "maximized", "fullscreened"):
            self.connect(f"notify::{prop}", lambda *_: self._apply_columns())
        self.connect("map", lambda *_: GLib.idle_add(self._apply_columns))

    # ------------------------------------------------------------------ #
    #  Construction
    # ------------------------------------------------------------------ #

    def _build(self) -> None:
        self.split = Adw.NavigationSplitView()
        self.split.set_min_sidebar_width(190)
        self.split.set_max_sidebar_width(240)
        self.split.set_sidebar(self._build_sidebar())
        self.split.set_content(self._build_content())
        self.set_content(self.split)

    # -- sidebar ------------------------------------------------------- #

    def _build_sidebar(self) -> Adw.NavigationPage:
        self.sidebar_list = Gtk.ListBox()
        self.sidebar_list.add_css_class("navigation-sidebar")
        self.sidebar_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.sidebar_list.connect("row-selected", self._on_sidebar_selected)

        self._add_sidebar_row(DASHBOARD, "Dashboard", header=False)
        self._add_sidebar_row(OVERVIEW, "Overview", header=False)
        for nav, sections in self.catalogue.nav_groups():
            self._add_sidebar_header(nav)
            for section in sections:
                self._add_sidebar_row(section.id, section.title)

        scroller = Gtk.ScrolledWindow(child=self.sidebar_list, vexpand=True)
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        toolbar = Adw.ToolbarView(content=scroller)
        toolbar.add_top_bar(Adw.HeaderBar(show_title=False))
        return Adw.NavigationPage(child=toolbar, title="Sections")

    def _add_sidebar_header(self, text: str) -> None:
        label = Gtk.Label(label=text.upper(), xalign=0)
        label.add_css_class("dim-label")
        label.add_css_class("caption")
        label.set_margin_top(10)
        label.set_margin_start(10)
        label.set_margin_bottom(2)
        row = Gtk.ListBoxRow(child=label, selectable=False, activatable=False)
        self.sidebar_list.append(row)

    def _add_sidebar_row(self, section_id: str, title: str, header: bool = True) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        box.set_margin_start(8)
        box.set_margin_end(8)
        box.set_margin_top(5)
        box.set_margin_bottom(5)

        label = Gtk.Label(label=title, xalign=0, hexpand=True)
        box.append(label)

        badge = Gtk.Label(label="")
        badge.add_css_class("caption")
        box.append(badge)

        row = Gtk.ListBoxRow(child=box)
        row.section_id = section_id  # type: ignore[attr-defined]
        self.sidebar_list.append(row)
        self._sidebar_rows[section_id] = badge

    # -- content ------------------------------------------------------- #

    def _build_content(self) -> Adw.NavigationPage:
        self.header = Adw.HeaderBar()

        self.preset_button = Gtk.MenuButton(label="No preset")
        self.preset_button.set_menu_model(self._preset_menu())
        self.preset_button.set_tooltip_text("Load a preset, capture this system, or save your selection")
        self.header.pack_start(self.preset_button)

        self.search_entry = Gtk.SearchEntry(placeholder_text="Search flags")
        self.search_entry.set_max_width_chars(22)
        self.search_entry.connect("search-changed", self._on_search)
        self.header.pack_start(self.search_entry)
        self.header.pack_start(self._build_filter_menu())

        # A button, not a label: "280 in effect" begs the question *which* 280,
        # and clicking is the obvious way to ask. It opens the Overview with
        # the matching filter on.
        self.counter = Gtk.Button(label="")
        self.counter.add_css_class("flat")
        self.counter.connect("clicked", self._on_counter_clicked)
        self.header.pack_end(self._menu_button())
        self.header.pack_end(self.counter)


        self.section_title = Gtk.Label(xalign=0)
        self.section_title.add_css_class("title-4")
        self.section_subtitle = Gtk.Label(xalign=0, wrap=True)
        self.section_subtitle.add_css_class("dim-label")
        self.section_subtitle.add_css_class("caption")

        heading = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        heading.set_margin_start(12)
        heading.set_margin_end(12)
        heading.set_margin_top(10)
        heading.append(self.section_title)
        heading.append(self.section_subtitle)

        self.grid_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.grid_box.set_margin_start(12)
        self.grid_box.set_margin_end(12)
        self.grid_box.set_margin_top(10)
        self.grid_box.set_margin_bottom(12)

        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        body.append(heading)
        body.append(self.grid_box)

        self.scroller = Gtk.ScrolledWindow(child=body, vexpand=True)
        self.scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.scroller.add_css_class("content-pane")

        toolbar = Adw.ToolbarView(content=self.scroller)
        toolbar.add_top_bar(self.header)
        toolbar.add_bottom_bar(self._build_footer())

        self.toast_overlay = Adw.ToastOverlay(child=toolbar)
        return Adw.NavigationPage(child=self.toast_overlay, title="Hardening settings")

    def _build_footer(self) -> Gtk.Widget:
        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        footer.set_margin_start(12)
        footer.set_margin_end(12)
        footer.set_margin_top(8)
        footer.set_margin_bottom(8)

        lock = Gtk.Label(label="Asks for your password")
        lock.add_css_class("lock-hint")
        footer.append(lock)

        self.reboot_hint = Gtk.Label(label="")
        self.reboot_hint.add_css_class("reboot-hint")
        footer.append(self.reboot_hint)

        spacer = Gtk.Box(hexpand=True)
        footer.append(spacer)

        self.revert_button = Gtk.Button(label="Discard changes")
        self.revert_button.add_css_class("flat")
        self.revert_button.connect("clicked", self._on_discard)
        footer.append(self.revert_button)

        self.review_button = Gtk.Button(label="Review")
        self.review_button.connect("clicked", self._on_review)
        footer.append(self.review_button)

        self.apply_button = Gtk.Button(label="Apply")
        self.apply_button.add_css_class("suggested-action")
        self.apply_button.connect("clicked", self._on_apply)
        footer.append(self.apply_button)

        return footer

    def _build_filter_menu(self) -> Gtk.MenuButton:
        """The filter chips, folded into one small button so they stay out of the way."""
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_margin_top(6)
        box.set_margin_bottom(6)
        box.set_margin_start(6)
        box.set_margin_end(6)

        self.filter_buttons: dict[str, Gtk.CheckButton] = {}
        for name, tooltip in FILTERS:
            check = Gtk.CheckButton(label=name)
            check.set_tooltip_text(tooltip)
            check.connect("toggled", self._on_filter, name)
            box.append(check)
            self.filter_buttons[name] = check

        clear = Gtk.Button(label="Clear filters")
        clear.add_css_class("flat")
        clear.set_margin_top(4)
        clear.connect("clicked", self._on_clear_filters)
        box.append(clear)

        popover = Gtk.Popover(child=box)
        self.filter_button = Gtk.MenuButton(popover=popover)
        # Not "funnel-symbolic" — that one is missing from the icon theme here
        # and renders as the broken-image glyph.
        self.filter_button.set_icon_name("view-sort-descending-symbolic")
        self.filter_button.set_tooltip_text("Filter which flags are shown")
        return self.filter_button

    def _on_clear_filters(self, _button: Gtk.Button) -> None:
        for check in self.filter_buttons.values():
            check.set_active(False)

    def _refresh_filter_button(self) -> None:
        count = len(self.active_filters)
        self.filter_button.set_label(f"{count}" if count else "")
        if count:
            self.filter_button.add_css_class("suggested-action")
        else:
            self.filter_button.remove_css_class("suggested-action")

    def _menu_button(self) -> Gtk.MenuButton:
        menu = Gio.Menu()
        view = Gio.Menu()
        view.append("Appearance…", "app.appearance")
        menu.append_section(None, view)
        help_section = Gio.Menu()
        help_section.append("About", "app.about")
        menu.append_section(None, help_section)

        button = Gtk.MenuButton(icon_name="open-menu-symbolic")
        button.set_menu_model(menu)
        return button

    def _preset_menu(self) -> Gio.Menu:
        menu = Gio.Menu()

        # "Discard changes" in the bottom bar already does this, but nobody
        # looks there for it: having loaded a preset from this menu, the way
        # back out is the first thing you expect to find in the same menu.
        # Without it the only apparent escape was restarting the app.
        clear = Gio.Menu()
        clear.append("No preset — clear staged changes", "app.clear-preset")
        menu.append_section(None, clear)

        shipped = Gio.Menu()
        for preset in presets_module.available():
            shipped.append(preset.name.title(), f"app.preset::{preset.key}")
        menu.append_section("Presets", shipped)

        actions = Gio.Menu()
        actions.append("Capture this system…", "app.capture")
        actions.append("Back up / restore your config files…", "app.backup")
        actions.append("Save selection as preset…", "app.save-preset")
        menu.append_section(None, actions)
        return menu

    # ------------------------------------------------------------------ #
    #  Section rendering
    # ------------------------------------------------------------------ #

    def show_section(self, section_id: str) -> None:
        """Navigate to a section from outside the sidebar (dashboard rows)."""
        self._show_section(section_id)

    def show_filtered(self, filter_name: str) -> None:
        """Open the Overview with exactly one filter active."""
        for name, check in self.filter_buttons.items():
            check.set_active(name == filter_name)
        self._show_section(OVERVIEW)

    def _on_counter_clicked(self, _button: Gtk.Button) -> None:
        self.show_filtered("changed" if self._staged_count() else "in effect")

    def _on_sidebar_selected(self, _list: Gtk.ListBox, row: Gtk.ListBoxRow | None) -> None:
        if row is None or not hasattr(row, "section_id"):
            return
        if row.section_id == self.current_section:
            return
        self._show_section(row.section_id)

    def _sync_sidebar_selection(self, section_id: str) -> None:
        """Keep the sidebar highlight on the section actually being shown.

        The ListBox selects its first row when it is realized, which would
        otherwise fire row-selected and drag the view back to Overview.
        """
        index = 0
        while (row := self.sidebar_list.get_row_at_index(index)) is not None:
            if getattr(row, "section_id", None) == section_id:
                if self.sidebar_list.get_selected_row() is not row:
                    self.sidebar_list.select_row(row)
                return
            index += 1

    def _show_section(self, section_id: str) -> None:
        self.current_section = section_id
        self._sync_sidebar_selection(section_id)
        # A new section starts at its top. The adjustment otherwise keeps the
        # previous section's position, so leaving sysctl.d from its bottom
        # opened the next section already scrolled to *its* bottom — footer
        # strip first, content seemingly missing above.
        self.scroller.get_vadjustment().set_value(0)
        child = self.grid_box.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self.grid_box.remove(child)
            child = nxt
        self._cards.clear()
        self._group_headers.clear()
        self._flows.clear()

        if section_id == DASHBOARD:
            from .dashboard import Dashboard

            self.section_title.set_label("Dashboard")
            self.section_subtitle.set_label(
                "How this machine is configured right now, where each setting "
                "comes from, and what is quietly wrong with it."
            )
            self.grid_box.append(Dashboard(self))
            self._refresh_chrome()
            return

        if section_id == OVERVIEW:
            self.section_title.set_label("Overview")
            self.section_subtitle.set_label(
                "Every flag in the catalogue, grouped by area. Enable anything from "
                "here — it stages exactly as it would in its own section. The "
                "sections that need their own editor are listed at the bottom."
            )
            groups = self.catalogue.by_group()
        else:
            section = self.catalogue.section(section_id)
            self.section_title.set_label(section.title)
            self.section_subtitle.set_label(section.desc)
            if section_id == "ufw":
                from .firewall import FirewallPage

                self.grid_box.append(FirewallPage(self))
                self._refresh_chrome()
                return
            if section_id in (
                "systemd", "bootloader", "permissions", "fstab", "usb", "tpm",
            ):
                from .pages import (
                    BootloaderPage, FstabPage, PermissionsPage, SandboxPage,
                    TpmPage, UsbPage,
                )

                page = {
                    "systemd": SandboxPage,
                    "bootloader": BootloaderPage,
                    "permissions": PermissionsPage,
                    "fstab": FstabPage,
                    "usb": UsbPage,
                    "tpm": TpmPage,
                }[section_id]
                self.grid_box.append(page(self))
                self._refresh_chrome()
                return
            if section_id == "packages":
                from .packages_page import PackagesPage

                self.grid_box.append(PackagesPage(self))
                self._refresh_chrome()
                return
            if section_id == "snap":
                from .snap_page import SnapPage

                self.grid_box.append(SnapPage(self))
                self._refresh_chrome()
                return
            if section_id == "apparmor":
                from .apparmor_page import ApparmorPage

                self.grid_box.append(ApparmorPage(self))
                self._refresh_chrome()
                return
            if section_id == "accounts":
                from .accounts_page import AccountsPage

                self.grid_box.append(AccountsPage(self))
                self._refresh_chrome()
                return
            if section_id == "integrity":
                from .integrity_page import IntegrityPage

                self.grid_box.append(IntegrityPage(self))
                self._refresh_chrome()
                return
            if section_id == "modprobe":
                from .kmod_page import KmodPage

                # This page renders the curated flags itself, one row per module
                # alongside every other module on the kernel, so it returns rather
                # than falling through to the card grid. Rendering both put 170
                # modules on screen twice, with a switch and a checkbox writing to
                # two different files.
                self.grid_box.append(KmodPage(self))
                self._refresh_chrome()
                return
            if section_id == "services":
                from .services import ServicesPage

                # The browser sits above the curated grid: the grid is what
                # presets can carry, the browser reaches everything else.
                self.grid_box.append(ServicesPage(self))
            if not section.implemented:
                self._show_pending(section)
                return
            groups = [
                (section.id, group, [f for f in section.flags if f.group == group])
                for group in section.group_order
            ]

        if section_id != OVERVIEW:
            notice = self._missing_package_notice(self.catalogue.section(section_id))
            if notice is not None:
                self.grid_box.append(notice)

        shown = 0
        for owner_id, group, flags in groups:
            visible = [f for f in flags if self._passes_filters(f)]
            if not visible:
                continue
            section = self.catalogue.section(owner_id)
            header = GroupHeader(section, group, self.staging)
            self._group_headers.append(header)
            self.grid_box.append(header)

            flow = Gtk.FlowBox()
            flow.set_selection_mode(Gtk.SelectionMode.NONE)
            flow.set_homogeneous(True)
            flow.set_column_spacing(8)
            flow.set_row_spacing(8)
            self._flows.append(flow)
            for flag in visible:
                card = FlagCard(
                    flag,
                    section,
                    self.staging,
                    self.states.get(flag.id),
                    self._unavailable_reason(section, flag),
                    self._advisory_note(flag),
                )
                self._cards.append(card)
                flow.append(card)
            self.grid_box.append(flow)
            shown += len(visible)

        if section_id == OVERVIEW:
            # by_group() only yields sections that have flags, so scrolling the
            # Overview reached 14 of the 25 sidebar entries and gave no sign the
            # other 11 existed. They cannot be rendered as cards — a rule list
            # or a mount table is not a toggle — so they are listed and linked.
            self.grid_box.append(self._dedicated_sections_group())

        if shown == 0:
            self.grid_box.append(self._empty_state())
        elif section_id != OVERVIEW:
            self.grid_box.append(self._section_footer_strip(section_id))

        self._apply_columns()
        self._refresh_chrome()

    #: Minimum card width from the mockup's `minmax(220px, 1fr)`, plus the 8px gap.
    CARD_MIN = 220
    CARD_GAP = 8

    def _column_count(self) -> int:
        """How many 220px cards fit across the content pane, capped at 3."""
        width = self.grid_box.get_width() or (self.get_width() - 260)
        fits = (width + self.CARD_GAP) // (self.CARD_MIN + self.CARD_GAP)
        return max(1, min(3, int(fits)))

    def _apply_columns(self) -> None:
        """Pin the grid to a column count derived from the pane width.

        A FlowBox picks its own column count from each child's *natural* width,
        which for these cards is wide enough that it settles on two and then
        stretches them. Setting min and max to the same number makes the
        breakpoints behave like the mockup's `repeat(auto-fit, minmax(220px, 1fr))`.
        """
        columns = self._column_count()
        self._columns = columns
        for flow in self._flows:
            flow.set_min_children_per_line(columns)
            flow.set_max_children_per_line(columns)

    def _dedicated_sections_group(self) -> Gtk.Widget:
        """The sections Overview cannot show as cards, with a way into each."""
        group = Adw.PreferencesGroup(
            title="Sections with their own editor",
            description=(
                "These are not lists of toggles, so they have no cards to show "
                "here. Everything they stage goes through the same review and "
                "apply as the flags above."
            ),
        )
        group.set_margin_top(14)

        for section in self.catalogue.sections:
            if any(section.id == owner for owner, _g, _f in self.catalogue.by_group()):
                continue
            row = Adw.ActionRow(title=section.title, subtitle=section.desc)
            row.set_subtitle_lines(3)
            row.set_activatable(True)
            row.connect("activated", self._on_open_section, section.id)

            open_button = Gtk.Button(label="Open", valign=Gtk.Align.CENTER)
            open_button.connect("clicked", self._on_open_section, section.id)
            row.add_suffix(open_button)
            group.add(row)
        return group

    def _on_open_section(self, _widget, section_id: str) -> None:
        self._show_section(section_id)

    def _missing_package_notice(self, section: Section) -> Gtk.Widget | None:
        """Why every card in this section is greyed out, said out loud.

        The reason was already computed per flag and attached to each card as a
        tooltip — but a card with a missing package is ``set_sensitive(False)``,
        and GTK does not deliver motion events to an insensitive widget, so that
        tooltip can never appear. The section read as uniformly dead with no
        explanation anywhere on screen. This puts the same sentence, plus the
        install command, where it cannot be missed.
        """
        if not section.requires_pkg or probe.package_present(section.requires_pkg):
            return None

        command = distro.install_hint(section.requires_pkg)
        group = Adw.PreferencesGroup()
        row = Adw.ActionRow(
            title=f"{section.requires_pkg} is not installed",
            subtitle=(
                f"Nothing on this system reads "
                f"{section.target or 'this section’s files'}, so these settings "
                f"are shown for reference but cannot be staged or applied. "
                f"Install it with:  {command}"
            ),
        )
        row.set_subtitle_lines(4)
        icon = Gtk.Image.new_from_icon_name("dialog-information-symbolic")
        row.add_prefix(icon)

        copy = Gtk.Button(label="Copy command", valign=Gtk.Align.CENTER)
        copy.set_tooltip_text(command)
        copy.connect("clicked", self._on_copy_install_hint, command)
        row.add_suffix(copy)

        group.add(row)
        group.set_margin_bottom(8)
        return group

    def _on_copy_install_hint(self, _button: Gtk.Button, command: str) -> None:
        self.get_clipboard().set(command)
        self.toast(f"Copied:  {command}")

    def _show_pending(self, section: Section) -> None:
        """A section whose dedicated editor is not built yet — say so plainly."""
        status = Adw.StatusPage(
            title=f"{section.title} is not wired up yet",
            icon_name="applications-engineering-symbolic",
        )
        status.set_description(
            f"{section.desc}\n\nThis section needs its own editor rather than a "
            f"grid of toggles, so it is specified but not built. It stages nothing "
            f"and cannot contribute to an Apply — see BUILD_PLAN {section.plan_ref}."
        )
        status.set_vexpand(True)
        self.grid_box.append(status)
        self._refresh_chrome()

    def _empty_state(self) -> Gtk.Widget:
        status = Adw.StatusPage(
            title="Nothing matches",
            description="No flag here matches the search and filters.",
            icon_name="system-search-symbolic",
        )
        status.set_vexpand(True)
        return status

    def _section_footer_strip(self, section_id: str) -> Gtk.Widget:
        """A table of contents for the section, sitting under its last group.

        Every group gets a button, wrapping onto further lines when they do
        not fit. The mockup's `first three · N more in this section` is gone
        deliberately: at the bottom of the page, "N more" read as content that
        exists but cannot be reached — "why can't I keep scrolling?" — when
        everything is in fact above, and these are shortcuts back up to it.
        """
        strip = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        strip.add_css_class("section-footer")
        strip.set_margin_top(4)

        row = Gtk.FlowBox()
        row.set_selection_mode(Gtk.SelectionMode.NONE)
        row.set_column_spacing(2)
        row.set_row_spacing(2)
        row.set_max_children_per_line(20)

        jump = Gtk.Label(label="jump back up to:")
        jump.add_css_class("dim-label")
        jump.add_css_class("caption")
        jump.set_valign(Gtk.Align.CENTER)
        row.append(jump)

        section = self.catalogue.section(section_id)
        for group in section.group_order:
            button = Gtk.Button(label=group)
            button.add_css_class("flat")
            button.connect("clicked", self._on_jump_to_group, group)
            row.append(button)
        strip.append(row)

        legend_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        legend_row.append(Gtk.Box(hexpand=True))
        for glyph, text, css in (
            ("●", "applied", "status-applied"),
            ("◐", "reboot", "status-pending-reboot"),
            ("◍", "drift", "status-differs"),
        ):
            legend = Gtk.Label(label=f"{glyph} {text}")
            legend.add_css_class(css)
            legend.add_css_class("caption")
            legend_row.append(legend)
        strip.append(legend_row)
        return strip

    def _on_jump_to_group(self, _button: Gtk.Button, group: str) -> None:
        self._scroll_to_group(group)

    def _scroll_to_group(self, group: str) -> None:
        """Scroll the content pane so this group's header is at the top.

        grab_focus() looked like it did this, but a GroupHeader is a plain
        Gtk.Box — not focusable — so the call failed silently and the buttons
        in the footer strip did nothing at all.
        """
        for header in self._group_headers:
            if header.group != group:
                continue
            # Bounds relative to the viewport are relative to what is on
            # screen, so the header's y is the distance to scroll by.
            found, rect = header.compute_bounds(self.scroller.get_child())
            if found:
                adjustment = self.scroller.get_vadjustment()
                adjustment.set_value(adjustment.get_value() + rect.get_y() - 8)
            break

    # ------------------------------------------------------------------ #
    #  Filtering
    # ------------------------------------------------------------------ #

    def _passes_filters(self, flag) -> bool:
        if self.search_text:
            haystack = " ".join(
                [flag.id, flag.key, flag.title, flag.desc, flag.why, flag.group]
            ).lower()
            if self.search_text not in haystack:
                return False

        state = self.states.get(flag.id)
        if "changed" in self.active_filters and not self.staging.is_changed(flag.id):
            return False
        if "in effect" in self.active_filters and (
            state is None
            or state.state not in (State.APPLIED, State.PENDING_REBOOT)
        ):
            return False
        if "drift" in self.active_filters and (
            state is None or state.state is not State.DIFFERS
        ):
            return False
        if "needs reboot" in self.active_filters and not flag.reboot:
            return False
        if "one-way" in self.active_filters and not (
            flag.one_way or flag.one_way_values
        ):
            return False
        if "not applied" in self.active_filters and (
            state is not None and state.state is State.APPLIED
        ):
            return False
        if "hide risky" in self.active_filters and flag.risk != "safe":
            return False
        return True

    def _unavailable_reason(self, section: Section, flag) -> str:
        """Why this flag *cannot* be set here. Empty means it can.

        Strictly things that would not work: a key this kernel does not have, a
        capability that is missing, a package that is not installed. "Your CPU
        does not need this" is not one of them — see _advisory_note.
        """
        state = self.states.get(flag.id)
        if state is not None and state.state is State.INVALID:
            return state.note
        for token in flag.needs:
            if not probe.has_capability(token):
                return probe.capability_reason(token)
        if section.requires_pkg and not probe.package_present(section.requires_pkg):
            return (
                f"Needs the {section.requires_pkg} package, which is not installed. "
                f"Install it with:  {distro.install_hint(section.requires_pkg)}"
            )
        return ""

    def _advisory_note(self, flag) -> str:
        """Something worth knowing about this flag, which does not block it.

        A mitigation for a bug this CPU reports as "Not affected" used to be
        greyed out. That was wrong: the flag applies perfectly well, and there
        are good reasons to set it anyway — a microcode update can change the
        verdict, the kernel's answer is not always right, and a preset captured
        here may be applied on a machine that *is* affected. So it is said, not
        enforced.
        """
        if flag.id in self.unaffected:
            return (
                "This CPU reports 'Not affected' for the bug this mitigates, so "
                "it will cost performance for no benefit here — but it still "
                "applies, and it matters if this config moves to another machine."
            )
        return ""

    def _on_search(self, entry: Gtk.SearchEntry) -> None:
        self.search_text = entry.get_text().strip().lower()
        self._show_section(self.current_section)

    def _on_filter(self, button: Gtk.CheckButton, name: str) -> None:
        if button.get_active():
            self.active_filters.add(name)
        else:
            self.active_filters.discard(name)
        self._refresh_filter_button()
        self._show_section(self.current_section)

    # ------------------------------------------------------------------ #
    #  Reacting to staging
    # ------------------------------------------------------------------ #

    def _on_staging_changed(self, _staging: Staging) -> None:
        for card in self._cards:
            card.refresh()
        for header in self._group_headers:
            header.refresh()
        self._refresh_chrome()

    def extras_payload(self) -> dict:
        """The staged state of the sections that are not flag grids."""
        extras: dict = {}
        if self.sandbox_changes:
            extras["sandbox"] = dict(self.sandbox_changes)
        if self.permission_changes:
            extras["permissions"] = dict(self.permission_changes)
        if self.fstab_changes:
            extras["fstab"] = dict(self.fstab_changes)
        if self.bootloader_change:
            extras["bootloader"] = dict(self.bootloader_change)
        if self.usb_change:
            extras["usb"] = dict(self.usb_change)
        if self.usb_port_changes:
            block = sorted({n for k, on in self.usb_port_changes.items() if on for n in k.split(",")})
            unblock = sorted({n for k, on in self.usb_port_changes.items() if not on for n in k.split(",")})
            extras["usb_ports"] = {"block": block, "unblock": unblock}
        if self.filemode_changes:
            extras["filemode"] = dict(self.filemode_changes)
        if self.module_blacklist:
            extras["debloat"] = sorted(self.module_blacklist)
        return extras

    def accounts_payload(self) -> dict:
        """The staged user/group deletions and membership changes."""
        payload: dict = {}
        if self.account_delete_users:
            payload["delete_users"] = sorted(self.account_delete_users)
            payload["remove_home"] = self.account_remove_home
        if self.account_delete_groups:
            payload["delete_groups"] = sorted(self.account_delete_groups)
        if self.account_remove_member:
            payload["remove_member"] = {
                user: sorted(groups)
                for user, groups in self.account_remove_member.items()
                if groups
            }
        return payload

    def firewall_changes(self) -> list[tuple[list[str], str]]:
        """The ufw commands the staged firewall edits would run."""
        if not self.firewall_dirty:
            return []
        try:
            return ufw_module.plan_commands(self.firewall_baseline, self.firewall)
        except ufw_module.UfwError:
            return []

    def _staged_count(self) -> int:
        return (
            self.staging.changed_count
            + len(self.firewall_changes())
            + len(self.unit_changes)
            + len(self.apparmor_changes)
            + len(self.sandbox_changes)
            + len(self.permission_changes)
            + len(self.fstab_changes)
            + len(self.usb_change)
            + len(self.usb_port_changes)
            + len(self.snap_changes)
            + len(self.package_removals)
            + len(self.module_blacklist)
            + len(self.filemode_changes)
            + len(self.account_delete_users)
            + len(self.account_delete_groups)
            + sum(len(groups) for groups in self.account_remove_member.values())
            + (1 if self.bootloader_change else 0)
        )

    def _refresh_chrome(self) -> None:
        count = self._staged_count()
        if count:
            self.counter.set_label(f"{count} changed")
            self.counter.add_css_class("changed-counter")
            self.counter.remove_css_class("dim-label")
            self.counter.set_tooltip_text(
                "Changes staged but not yet written. Review shows the exact "
                "diff. Click to see which flags."
            )
        else:
            # Nothing staged. Showing "0 changed" on a machine that is already
            # heavily configured reads as "nothing is set", so show what is
            # actually in effect instead.
            in_effect = sum(
                1
                for state in self.states.values()
                if state.state in (State.APPLIED, State.PENDING_REBOOT)
            )
            self.counter.set_label(f"{in_effect} in effect")
            self.counter.remove_css_class("changed-counter")
            self.counter.add_css_class("dim-label")
            self.counter.set_tooltip_text(
                "Settings already in effect on this machine, however they got "
                "that way. Nothing is staged to change. Click to see which."
            )
        self.apply_button.set_sensitive(count > 0)
        self.review_button.set_sensitive(count > 0)
        self.revert_button.set_sensitive(count > 0)

        reboot = self.staging.reboot_staged()
        self.reboot_hint.set_label(
            f"{BADGE_REBOOT} {len(reboot)} change{'s' if len(reboot) != 1 else ''} "
            "take effect after reboot"
            if reboot
            else ""
        )

        name = self.staging.preset_name
        if name and self.staging.changed_count:
            self.preset_button.set_label(f"{name} (modified)")
        elif name:
            self.preset_button.set_label(name)
        else:
            self.preset_button.set_label("No preset")

        for section in self.catalogue.sections:
            badge = self._sidebar_rows.get(section.id)
            if badge is None:
                continue
            changed = self.staging.changed_in_section(section.id)
            drift = sum(
                1
                for f in section.flags
                if (s := self.states.get(f.id)) and s.state is State.DIFFERS
            )
            pending = sum(
                1
                for f in section.flags
                if (s := self.states.get(f.id)) and s.state is State.PENDING_REBOOT
            )
            if changed:
                badge.set_label(str(changed))
                badge.add_css_class("changed-counter")
            elif drift:
                badge.set_label(f"{BADGE_DRIFT} {drift}")
                badge.remove_css_class("changed-counter")
                badge.add_css_class("status-differs")
            elif pending:
                badge.set_label(f"{BADGE_REBOOT} {pending}")
                badge.remove_css_class("changed-counter")
                badge.add_css_class("status-pending-reboot")
            else:
                badge.set_label("")

    # ------------------------------------------------------------------ #
    #  Actions
    # ------------------------------------------------------------------ #

    def _on_discard(self, _button: Gtk.Button) -> None:
        self.firewall = self.firewall_baseline.copy()
        self.firewall_dirty = False
        self.unit_changes.clear()
        self.apparmor_changes.clear()
        self.apparmor = apparmor_module.read_unprivileged()
        for staged in (self.sandbox_changes, self.permission_changes,
                       self.fstab_changes, self.bootloader_change, self.usb_change,
                       self.usb_port_changes, self.snap_changes, self.package_removals, self.module_blacklist,
                       self.filemode_changes,
                       self.account_delete_users, self.account_delete_groups,
                       self.account_remove_member):
            staged.clear()
        self.package_cascade = None
        self.account_remove_home = False
        self.apparmor_changes.clear()
        self.staging.reset_to_baseline()
        self._show_section(self.current_section)

    def _on_review(self, _button: Gtk.Button) -> None:
        from .review import ReviewDialog

        ReviewDialog(self, apply_callback=None).present()

    def _on_apply(self, _button: Gtk.Button) -> None:
        from .review import ReviewDialog

        ReviewDialog(self, apply_callback=self.run_apply).present()

    def run_apply(self) -> None:
        """Hand the staged selection to the helper, then refresh from the system."""
        from .review import ApplyProgressDialog

        ApplyProgressDialog(self).present()

    def refresh_from_system(self, facts=None) -> None:
        """Re-probe after an Apply so every dot and badge tells the truth again.

        The only caller is a *successful* Apply (ApplyProgressDialog._finish),
        so every staged ad-hoc change below just ran and must not be re-offered.
        Left alone, the "N changed" counter stays wrong and a second Apply
        re-runs commands against targets that no longer exist — userdel on an
        already-deleted account, apt-get remove on an already-removed package —
        which fails loudly instead of doing nothing.
        """
        # probe.gather() shells out to systemctl and gsettings and re-reads
        # every target file. Done on the main thread it freezes the window for
        # as long as it takes, which looked exactly like the app hanging after
        # a successful apply. The dialog now gathers on its worker and hands
        # the result in.
        self.facts = facts if facts is not None else probe.gather(self.catalogue)
        self.states = probe.all_states(self.catalogue, self.facts, self.staging.selection)
        self.staging.rebaseline(self.facts)
        # Policies re-read from the readable files; rules keep whatever the last
        # privileged read gave us rather than silently reverting to "unknown".
        refreshed = ufw_module.read_unprivileged()
        refreshed.rules = self.firewall.rules
        refreshed.rules_loaded = self.firewall.rules_loaded
        self.firewall = refreshed
        self.firewall_baseline = refreshed.copy()
        self.firewall_dirty = False
        self.unit_changes.clear()

        self.apparmor_changes.clear()
        self.apparmor = apparmor_module.read_unprivileged()
        for staged in (
            self.sandbox_changes, self.permission_changes, self.fstab_changes,
            self.usb_change, self.usb_port_changes, self.snap_changes,
            self.package_removals, self.module_blacklist, self.filemode_changes, self.account_delete_users,
            self.account_delete_groups, self.account_remove_member,
        ):
            staged.clear()
        self.bootloader_change.clear()
        self.package_cascade = None
        self.account_remove_home = False
        # These are read once and cached on first visit to the page (packages,
        # snap, accounts); drop the cache so a later visit re-reads current
        # state instead of the list from before the apply.
        for attr in ("packages", "snaps", "accounts_users", "accounts_groups"):
            if hasattr(self, attr):
                delattr(self, attr)

        self._show_section(self.current_section)

    def toast(self, message: str, timeout: int = 4) -> None:
        toast = Adw.Toast(title=message, timeout=timeout)
        self.toast_overlay.add_toast(toast)


