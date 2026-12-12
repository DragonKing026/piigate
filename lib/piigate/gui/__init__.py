"""Settings window (GTK 4 + libadwaita).

Text is drawn by the cairo renderer. GTK's GPU renderers (Vulkan, GL) cut every glyph out of a shared glyph atlas,
and in GTK 4.22 that cut picked up pixels of neighbouring glyphs: stray accents and dots over the title and the
group headings ("Analiza" drawn with marks over the "A" and the "i"). Cairo rasterises each glyph on its own, with no
atlas, and the window is a plain form, so it needs no GPU. Set before any module of this package imports Gtk (GTK reads
the variable when the window is realised); an explicit GSK_RENDERER in the environment still wins."""

import os

os.environ.setdefault("GSK_RENDERER", "cairo")
