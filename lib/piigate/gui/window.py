"""The settings window: GTK4 + libadwaita, layout "A" (sidebar with groups and the history, rows on the right, a bar with
the unsaved changes). It runs as the user and writes nothing: a save is `sudo -A piigate-admin set …` (the rootwhy dialog
shows the whole command), a restore `piigate-admin restore …`; the helper validates, diffs and keeps the history."""

import sys
import threading

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk  # noqa: E402

from piigate import config, consent, schema  # noqa: E402

from . import history, model, rows  # noqa: E402

HISTORY = "history"


class SettingsWindow(Adw.ApplicationWindow):
    def __init__(self, app, admin_argv, explain: dict):
        super().__init__(application=app, title=model.tr("title"), default_width=980, default_height=680)
        self.admin_argv, self.explain = admin_argv, explain
        self.system = config.system_mode()
        self.read_only = not self.system
        self.busy = False
        self.syncing = False  # programmatic changes of the sidebar selection / search text must not reopen pages
        self.tracker: list = []
        self.current = None
        self.state: dict = {}
        self.entries: list = []

        self.banner = Adw.Banner(revealed=False)
        self.toasts = Adw.ToastOverlay()
        self.content = Adw.ToolbarView()
        self.content_page = Adw.NavigationPage(title=model.tr("title"), child=self.content)
        header = Adw.HeaderBar()
        self.content.add_top_bar(header)
        self.content.add_top_bar(self.banner)
        self.content.add_bottom_bar(self._build_bar())
        split = Adw.NavigationSplitView(sidebar=self._build_sidebar(), content=self.content_page)
        self.toasts.set_child(split)
        self.set_content(self.toasts)

        self.force_close = False
        self.connect("close-request", self._close_requested)
        self.reload()
        self.select(self.current or schema.GROUPS[0][0])

    def _close_requested(self, _win) -> bool:
        """With unsaved edits: ask (discard / keep editing); there is no save from here. True stops the close."""
        if self.force_close or self.read_only or not self.editor.changed():
            return False
        dialog = Adw.AlertDialog(heading=model.tr("close_q"), body=model.tr("close_body"))
        dialog.add_response("keep", model.tr("keep_editing"))
        dialog.add_response("discard", model.tr("discard"))
        dialog.set_response_appearance("discard", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("keep")
        dialog.set_close_response("keep")
        dialog.connect("response", lambda _d, r: r == "discard" and (setattr(self, "force_close", True), self.close()))
        dialog.present(self)
        return True

    # --- structure ---------------------------------------------------------------------------------------

    def _build_sidebar(self) -> Adw.NavigationPage:
        self.search = Gtk.SearchEntry(placeholder_text=model.tr("search"), margin_start=8, margin_end=8, margin_top=6)
        self.search.connect("search-changed", self._searched)
        self.sidebar = Gtk.ListBox(css_classes=["navigation-sidebar"])
        lg = model.lang()
        self.sidebar_keys = [k for k, _t in schema.GROUPS] + [HISTORY]
        for key, titles in (*schema.GROUPS, (HISTORY, {lg: model.tr("history")})):
            label = Gtk.Label(label=titles[lg], xalign=0, margin_top=10, margin_bottom=10, margin_start=6)
            self.sidebar.append(label)
        self.sidebar.connect("row-selected", lambda _lb, r: r and not self.syncing and self._open(self.sidebar_keys[r.get_index()]))
        view = Adw.ToolbarView(content=Gtk.ScrolledWindow(child=self.sidebar, vexpand=True))
        view.add_top_bar(Adw.HeaderBar())
        view.add_top_bar(self.search)
        return Adw.NavigationPage(title=model.tr("settings_of"), child=view)

    def _build_bar(self) -> Gtk.ActionBar:
        self.bar = Gtk.ActionBar(revealed=False)
        self.bar_label = Gtk.Label()
        self.bar.pack_start(self.bar_label)
        save = Gtk.Button(label=model.tr("save"), css_classes=["suggested-action"])
        save.connect("clicked", lambda _b: self.preview())
        diff = Gtk.Button(label=model.tr("show_diff"))
        diff.connect("clicked", lambda _b: self.preview())
        discard = Gtk.Button(label=model.tr("discard"))
        discard.connect("clicked", lambda _b: self.discard())
        self.save_button = save
        for b in (save, discard, diff):
            self.bar.pack_end(b)
        return self.bar

    # --- state -------------------------------------------------------------------------------------------

    def reload(self) -> None:
        """Reads the system configuration and the history again; edits are dropped."""
        self.banner.set_revealed(False)
        self.read_only = not self.system  # a broken configuration that loads fine again makes the window editable again
        try:
            self.state = model.load_state() if self.system else {"effective": model._defaults()}
        except ValueError as e:
            self.state = {"effective": model._defaults()}
            self.read_only = True
            self.show_banner(f"{model.tr('broken')} {e}")
        if self.read_only and self.system is False:
            self.show_banner(model.tr("not_system"))
        if hasattr(self, "editor"):
            self.editor.rebase(self.state["effective"])
        else:
            self.editor = model.Editor(self.state["effective"])
        self.entries = model.history() if self.system else []
        self.update_bar()

    def show_banner(self, text: str) -> None:
        self.banner.set_title(text)
        self.banner.set_revealed(True)

    def update_bar(self) -> None:
        n = len(self.editor.changed())
        self.bar_label.set_text(model.tr("unsaved", n=model.n_settings(n)))
        self.bar.set_revealed(n > 0 and not self.read_only)
        self.save_button.set_sensitive(not self.busy)

    def on_change(self) -> None:
        rows.mark(self.editor, self.tracker)
        self.update_bar()

    def discard(self) -> None:
        self.editor.reset()
        self.select(self.current if self.current != HISTORY else schema.GROUPS[0][0])
        self.update_bar()

    # --- pages -------------------------------------------------------------------------------------------

    def select(self, key: str) -> None:
        """Opens the page of `key` (a group or HISTORY) and selects it in the sidebar."""
        self.syncing = True
        self.sidebar.select_row(self.sidebar.get_row_at_index(self.sidebar_keys.index(key)))
        self.syncing = False
        self._open(key)

    def _open(self, key: str) -> None:
        self.current = key
        self.syncing = True
        self.search.set_text("")
        self.syncing = False
        if key == HISTORY:
            self.tracker = []
            page = history.build(self.entries, self.restore_preview, self.read_only)
        else:
            page = self._settings_page([s for s in schema.SETTINGS if s.group == key], dict(schema.GROUPS)[key][model.lang()])
        self._show(page, key)

    def _searched(self, entry) -> None:
        if self.syncing:
            return
        if entry.get_text().strip():
            self.show_search(entry.get_text())
        else:
            self._open(self.current or schema.GROUPS[0][0])

    def show_search(self, query: str) -> None:
        found = [s for s in schema.SETTINGS if model.matches(s, query)]
        self._show(self._settings_page(found, model.tr("results")), None)

    def _settings_page(self, settings, title: str) -> Adw.PreferencesPage:
        self.tracker = []
        page = Adw.PreferencesPage()
        group = Adw.PreferencesGroup(title=title)
        for s in settings:
            row = rows.make_row(s, self.editor, self.on_change, self.tracker)
            row.set_sensitive(not self.read_only)
            group.add(row)
        page.add(group)
        rows.mark(self.editor, self.tracker)
        return page

    def _show(self, page, key) -> None:
        self.content.set_content(page)
        titles = dict(schema.GROUPS)
        self.content_page.set_title(model.tr("history") if key == HISTORY else titles[key][model.lang()] if key else model.tr("results"))

    # --- preview and save --------------------------------------------------------------------------------

    def preview(self) -> None:
        if self.busy or self.read_only:
            return
        if problems := [e for e in schema.validate(self.editor.values(), probe=False) if e.split(":", 1)[0] in self.editor.changed()]:
            self.show_banner(f"{model.tr('bad_value')}: {problems[0]}")
            return
        diff = self.editor.diff()
        ops = self.editor.ops()
        if bad := model.ops_problem(ops):
            self.show_banner(bad)
            return
        argv = self.admin_argv(ops, "")
        if msg := model.too_big(len(ops), argv):
            self.show_banner(msg)
            return
        self._dialog(model.tr("save_n", n=model.n_settings(len(self.editor.changed()))), model.tr("save"), diff, lambda note: self.admin_argv(ops, note), model.tr("saved"), len(ops))

    def restore_preview(self, entry_id: str) -> None:
        if self.busy:
            return
        if self.editor.changed():
            self.show_banner(model.tr("pending"))
            return
        try:
            plan = model.restore_plan(entry_id)
        except ValueError as e:
            self.show_banner(f"{model.tr('failed')} {e}")
            return
        if not plan["expected"]:
            self.show_banner(model.tr("no_changes"))
            return
        expected, n = plan["expected"], len(plan["expected"])
        argv = model.restore_argv(entry_id, expected, "")
        if msg := model.too_big(n, argv):
            self.show_banner(msg)
            return
        self._dialog(model.tr("restore_q", id=entry_id), model.tr("restore") + "… 🔑", plan["diff"],
                     lambda note: model.restore_argv(entry_id, expected, note), model.tr("restored"), n)  # fmt: skip

    def _dialog(self, title: str, action: str, diff: list, make_argv, done_text: str, n_ops: int) -> None:
        dialog = Adw.Dialog(title=title, content_width=600, content_height=560)
        view = Adw.ToolbarView()
        header = Adw.HeaderBar(show_end_title_buttons=False, show_start_title_buttons=False)
        cancel = Gtk.Button(label=model.tr("cancel"))
        cancel.connect("clicked", lambda _b: dialog.close())
        ok = Gtk.Button(label=action, css_classes=["suggested-action"])
        header.pack_start(cancel)
        header.pack_end(ok)
        view.add_top_bar(header)
        page = Adw.PreferencesPage()
        by_group = {g: Adw.PreferencesGroup(title=t[model.lang()]) for g, t in schema.GROUPS}
        known = schema.by_key()
        loosening = False
        for d in diff:
            s = known[d["key"]]
            row = Adw.ActionRow(title=s.title[model.lang()], subtitle="\n".join(model.diff_lines(d)))
            row.set_use_markup(False)
            if d["loosening"]:
                loosening = True
                row.add_css_class("piigate-loosening")
                row.add_prefix(Gtk.Image.new_from_icon_name("dialog-warning-symbolic"))
                row.set_subtitle(row.get_subtitle() + "\n⚠ " + model.effect(s)[model.lang()])
            by_group[s.group].add(row)
        for g in by_group.values():
            page.add(g)
        extra = Adw.PreferencesGroup(description=(f"⚠ {model.tr('loosens')}. " if loosening else "") + model.tr("pw_info"))
        note = Adw.EntryRow(title=model.tr("note"))
        extra.add(note)
        page.add(extra)
        view.set_content(page)
        dialog.set_child(view)
        ok.connect("clicked", lambda _b: (self._start(make_argv(note.get_text().strip()), note.get_text().strip(), done_text, n_ops), dialog.close()))
        dialog.present(self)

    def _start(self, argv: list, note: str, done_text: str, n_ops: int) -> None:
        if problem := model.description_problem(note):
            self.show_banner(problem)
            return
        if msg := model.too_big(n_ops, argv):  # again, now with the note
            self.show_banner(msg)
            return
        if consent.askpass() is None:
            self.show_banner(model.tr("no_askpass"))
            return
        self.busy = True
        self.content.set_sensitive(False)  # edits made while the helper runs would be wiped by the reload
        self.banner.set_revealed(False)
        self.toasts.add_toast(Adw.Toast(title=model.tr("saving"), timeout=2))
        self.update_bar()
        reason = f"piigate settings: {note or 'change settings'}"

        def work() -> None:
            outcome = model.run_guarded(
                lambda: consent.run_privileged(argv, reason, self.explain, need_display=False, capture_stderr=True)
            )
            GLib.idle_add(self._finished, outcome, done_text)

        threading.Thread(target=work, daemon=True).start()

    def _finished(self, outcome, done_text: str) -> bool:
        self.busy = False
        self.content.set_sensitive(True)
        if outcome == "granted":
            self.reload()
            self.select(self.current or schema.GROUPS[0][0])
            self.toasts.add_toast(Adw.Toast(title=done_text))
        elif outcome == "cancelled":
            self.show_banner(model.tr("cancelled"))
        else:
            detail = getattr(outcome, "detail", "") or ""
            self.show_banner(f"{model.tr('failed')} {detail or model.tr('exit_code')}".strip())
        self.update_bar()
        return False  # GLib.idle_add: once


def run(admin_argv=None, explain: dict | None = None) -> int:
    """Opens the window; returns the exit code. `admin_argv(ops, description)` builds the `set` command (cli.admin_argv)."""
    if admin_argv is None:
        import cli  # lib/cli.py: the same command line the CLI uses

        admin_argv, explain = cli.admin_argv, cli.ADMIN_EXPLAIN
    app = Adw.Application(application_id="io.github.dragonking026.piigate.settings")

    def activate(application) -> None:
        Gtk.Window.set_default_icon_name("io.github.dragonking026.piigate.settings")
        provider = Gtk.CssProvider()
        provider.load_from_data(rows.CSS)
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        SettingsWindow(application, admin_argv, explain or {}).present()

    app.connect("activate", activate)
    return app.run(sys.argv[:1])
