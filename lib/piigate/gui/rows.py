"""One libadwaita row per setting, by `Setting.kind`. A row writes into the `Editor` and calls `on_change`; it never
touches a file. Texts of settings come from the schema (pl/en)."""

import json

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from piigate import schema  # noqa: E402

from . import model  # noqa: E402

CSS = b"""
.piigate-changed { box-shadow: inset 4px 0 0 0 #e5a50a; }
.piigate-loosening { color: @error_color; }
"""


def _plain(row) -> None:
    row.set_use_markup(False)  # values (paths, patterns) are data, not markup


def _decorate(row, s: schema.Setting, editor, tracker: list) -> None:
    lg = model.lang()
    if isinstance(row, Adw.EntryRow):  # no subtitle: the hint goes into the title
        row.set_title(f"{s.title[lg]} — {s.help[lg]}")
    else:
        row.set_title(s.title[lg])
        row.set_subtitle(s.help[lg])
    _plain(row)
    tracker.append((s.key, row))


def mark(editor, tracker: list) -> None:
    """The yellow marker on every row whose value differs from the saved one."""
    changed = set(editor.changed())
    bad = {e.split(":", 1)[0] for e in schema.validate(editor.values(), probe=False)}
    for key, row in tracker:
        (row.add_css_class if key in changed else row.remove_css_class)("piigate-changed")
        (row.add_css_class if key in bad else row.remove_css_class)("error")


def _list_row(s, editor, on_change, tracker) -> Adw.ExpanderRow:
    row = Adw.ExpanderRow()
    _decorate(row, s, editor, tracker)
    shown: list = []
    add = Adw.EntryRow(title=model.tr("add"))
    add.set_show_apply_button(True)
    row.add_row(add)

    def render() -> None:
        for r in shown:
            row.remove(r)
        shown.clear()
        items = editor.get(s.key) or []
        for item in items:
            r = Adw.ActionRow(title=str(item))
            _plain(r)
            btn = Gtk.Button(icon_name="list-remove-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"])
            btn.connect("clicked", lambda _b, it=item: remove(it))
            r.add_suffix(btn)
            row.add_row(r)
            shown.append(r)
        if not items:
            row.set_subtitle(f"{s.help[model.lang()]} — {model.tr('none')}")
        else:
            row.set_subtitle(f"{s.help[model.lang()]} ({len(items)})")

    def remove(item) -> None:
        editor.set(s.key, [x for x in editor.get(s.key) or [] if x != item])
        render()
        on_change()

    def added(_entry) -> None:
        value = add.get_text().strip()
        items = editor.get(s.key) or []
        if value and value not in items:
            editor.set(s.key, [*items, value])
            add.set_text("")
            render()
            on_change()

    add.connect("apply", added)
    render()
    row.refresh = render  # type: ignore[attr-defined]
    return row


def make_row(s: schema.Setting, editor, on_change, tracker: list):
    """The row for `s`; `tracker` collects (key, row) pairs for `mark`."""
    key, kind = s.key, s.kind
    if kind in ("path_list", "str_list", "regex_list"):
        return _list_row(s, editor, on_change, tracker)
    if kind == "bool":
        row = Adw.SwitchRow()
        _decorate(row, s, editor, tracker)
        row.set_active(bool(editor.get(key)))
        row.connect("notify::active", lambda r, _p: (editor.set(key, r.get_active()), on_change()))
        return row
    if kind in ("int", "float"):
        lo = -(10**12) if s.min is None else s.min
        hi = 10**12 if s.max is None else s.max
        step = 1 if kind == "int" else 0.05
        row = Adw.SpinRow(adjustment=Gtk.Adjustment(lower=lo, upper=hi, step_increment=step, page_increment=step * 10),
                          digits=0 if kind == "int" else 2)  # fmt: skip
        _decorate(row, s, editor, tracker)
        row.set_value(float(editor.get(key)))

        def spun(r, _p):
            v = r.get_value()
            editor.set(key, int(round(v)) if kind == "int" else round(v, 4))
            on_change()

        row.connect("notify::value", spun)
        return row
    if kind == "choice":
        row = Adw.ComboRow(model=Gtk.StringList.new(list(s.choices)))
        _decorate(row, s, editor, tracker)
        row.set_selected(s.choices.index(editor.get(key)) if editor.get(key) in s.choices else 0)
        row.connect("notify::selected", lambda r, _p: (editor.set(key, s.choices[r.get_selected()]), on_change()))
        return row
    # str, path, url: text; dict, argv: JSON text (an invalid text stays a string, and the schema check blocks the save)
    row = Adw.EntryRow()
    _decorate(row, s, editor, tracker)
    value = editor.get(key)
    structured = kind in ("dict", "argv", "tool_list")
    if structured:  # unset (None) is an empty field, as an emptied field saves None — never the text "null"
        row.set_text("" if value is None else json.dumps(value, ensure_ascii=False))
    else:
        row.set_text(value or "")

    def edited(r, _p=None):
        text = r.get_text()
        if structured:
            try:
                editor.set(key, json.loads(text) if text.strip() else None)
            except ValueError:
                editor.set(key, text)
        else:
            editor.set(key, text)
        on_change()

    row.connect("changed", edited)
    return row
