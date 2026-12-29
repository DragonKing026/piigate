"""Sensors: cheap masking of certain identifiers (checksums) in EVERY Bash/Read/Grep output.

Second line of defence for data that bypassed the gate (a file copied elsewhere, `python -c`).
No network, milliseconds; does not detect names or addresses — only the full text filter does that (`piigate text`,
the MCP tools).
"""

from . import project, rules


def mask(text: str, cfg: dict) -> tuple[str, int]:
    c = cfg.get("sensors", {})
    counter = 0

    disjoint, end = [], -1  # project patterns — masked like PESEL; on overlap the first one wins
    for f in sorted(project.fragments(text, cfg), key=lambda f: (f.start, -f.end)):
        if f.start >= end:
            disjoint.append(f)
            end = f.end

    def hide(spans: list[tuple[int, int, str]]) -> None:
        nonlocal text, counter
        for start, end, label in reversed(spans):
            text = text[:start] + f"[{label} hidden by piigate]" + text[end:]
        counter += len(spans)

    hide([(f.start, f.end, f.type_) for f in disjoint])
    # searched in the detection view (a non-breaking space is a space), cut out of the text: the offsets are the same
    if c.get("account", True):
        view = rules.detection_view(text)
        hide([(*m.span(), "ACCOUNT") for m in rules.ACCOUNT_RE.finditer(view) if rules.iban_valid(m.group())])
    if c.get("pesel", True):
        hide([(*m.span(), "PESEL") for m in rules.PESEL_RE.finditer(text) if rules.pesel_valid(m.group())])
    if c.get("card", True):
        spans = rules.card_spans(rules.detection_view(text), lambda digits, _: len(digits) >= 15 and not digits.startswith("0"))
        hide([(start, end, "CARD") for start, end in spans])
    return text, counter


BINARY_KEYS = frozenset({"base64", "image_data", "blob"})


def mask_leaves(value, cfg: dict):
    """(value with every string leaf masked, how many were hidden) — for a tool result that is not one plain text field
    (a notebook, a list of file names, an embedded resource). The shape stays; encoded binary fields are left alone."""
    if isinstance(value, str):
        return mask(value, cfg)
    if isinstance(value, list):
        pairs = [mask_leaves(v, cfg) for v in value]
        return [v for v, _ in pairs], sum(n for _, n in pairs)
    if isinstance(value, dict):
        done = {k: (v, 0) if k in BINARY_KEYS else mask_leaves(v, cfg) for k, v in value.items()}
        return {k: v for k, (v, _) in done.items()}, sum(n for _, n in done.values())
    return value, 0
