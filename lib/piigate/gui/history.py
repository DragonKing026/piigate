"""The "Change history" page: the saves from the root journal (each with Restore) and the "Status" block
(`system.checks()`: installation and the effect of the user's overlay)."""

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from piigate import system  # noqa: E402

from . import model  # noqa: E402

MAX_SHOWN = 50


def build(entries: list[dict], on_restore, read_only: bool) -> Adw.PreferencesPage:
    page = Adw.PreferencesPage()
    saves = Adw.PreferencesGroup(title=model.tr("saves"))
    for e in entries[:MAX_SHOWN]:
        n = len(e["ops"])
        row = Adw.ActionRow(title=f"{model.short_time(e['time'])} · {n} {model.tr('changes')}")
        row.set_use_markup(False)
        if e["restored"]:
            subtitle = f"{model.tr('restore_from')} {e['restored']}"
        else:
            subtitle = e["description"] or "; ".join(e["ops"][:3])
        row.set_subtitle(subtitle)
        if e["restorable"] and not read_only:
            button = Gtk.Button(label=model.tr("restore"), valign=Gtk.Align.CENTER)
            button.connect("clicked", lambda _b, eid=e["id"]: on_restore(eid))
            row.add_suffix(button)
        saves.add(row)
    if not entries:
        saves.add(Adw.ActionRow(title=model.tr("no_history")))
    page.add(saves)

    state = Adw.PreferencesGroup(title=model.tr("state"))
    try:
        checks = system.checks()
    except Exception as e:  # noqa: BLE001 — the window must open even when a check fails
        state.add(Adw.ActionRow(title=f"{type(e).__name__}"))
        checks = []
    for c in checks:
        row = Adw.ActionRow(title=c.text[model.lang()])
        row.set_use_markup(False)
        icon = Gtk.Image.new_from_icon_name("emblem-ok-symbolic" if c.ok else "dialog-warning-symbolic")
        if not c.ok:
            icon.add_css_class("error")
        row.add_prefix(icon)
        state.add(row)
    page.add(state)
    return page
