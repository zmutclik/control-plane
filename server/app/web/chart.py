"""Geometri chart batang harian untuk SVG di template, tanpa library JS."""
from __future__ import annotations

import math

BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]
W, H = 920, 220            # viewBox
LEFT, RIGHT, TOP, BOTTOM = 56, 8, 12, 28


def angka(n: int | float | None) -> str:
    return "-" if n is None else f"{round(n):,}".replace(",", ".")


def singkat(n: float) -> str:
    """Label sumbu: 1.200 -> 1,2 rb, 3.400.000 -> 3,4 jt."""
    for div, suffix in ((1e9, " M"), (1e6, " jt"), (1e3, " rb")):
        if n >= div:
            return f"{n / div:.1f}".rstrip("0").rstrip(".").replace(".", ",") + suffix
    return angka(n)


def _nice_max(v: float) -> tuple[float, float]:
    """(batas atas, jarak garis) yang bulat, kira-kira 4 garis."""
    if v <= 0:
        return 4, 1
    raw = max(v / 4, 1)  # jumlah query selalu bulat
    mag = 10 ** math.floor(math.log10(raw))
    step = next(m * mag for m in (1, 2, 5, 10) if m * mag >= raw)
    return step * math.ceil(v / step), step


def tanggal(d) -> str:
    return f"{d.day} {BULAN[d.month - 1]} {d.year}"


def bars(points: list[dict]) -> dict:
    """points: [{"day", "count" (None = tidak ada data), "complete"}] dari yang terlama."""
    counts = [p["count"] for p in points if p["count"] is not None]
    top, step = _nice_max(max(counts, default=0))
    plot_w, plot_h = W - LEFT - RIGHT, H - TOP - BOTTOM
    band = plot_w / max(1, len(points))
    bw = max(1.0, min(24.0, band - 2))  # celah 2px antar batang
    r = min(2.0, bw / 2)
    out = []
    for i, p in enumerate(points):
        x = LEFT + i * band
        c = p["count"]
        h = 0 if not c else max(1.0, c / top * plot_h)
        y = TOP + plot_h - h
        bx = x + (band - bw) / 2
        # ujung atas membulat, pangkal di sumbu tetap persegi
        path = (f"M{bx:.1f},{TOP + plot_h:.1f}V{y + r:.1f}Q{bx:.1f},{y:.1f} {bx + r:.1f},{y:.1f}"
                f"H{bx + bw - r:.1f}Q{bx + bw:.1f},{y:.1f} {bx + bw:.1f},{y + r:.1f}V{TOP + plot_h:.1f}Z") if h else ""
        label = (f"{tanggal(p['day'])}: " + ("tidak ada data" if c is None else f"{angka(c)} query")
                 + ("" if p["complete"] or c is None else " (hari ini, masih bertambah)"))
        out.append({"x": round(x, 1), "w": round(band, 1), "path": path, "label": label,
                    "partial": not p["complete"], "missing": c is None})
    yticks = [{"y": round(TOP + plot_h - v / top * plot_h, 1), "label": singkat(v)}
              for v in (step * k for k in range(int(round(top / step)) + 1))]
    xticks = [{"x": round(LEFT + i * band + band / 2, 1), "label": f"{p['day'].day} {BULAN[p['day'].month - 1]}"}
              for i, p in enumerate(points) if p["day"].day == 1]
    full = [p for p in points if p["count"] is not None and p["complete"]]
    peak = max(full, key=lambda p: p["count"], default=None)
    return {
        "w": W, "h": H, "left": LEFT, "right": W - RIGHT, "base": TOP + plot_h, "bars": out, "yticks": yticks,
        "xticks": xticks, "has_data": bool(counts), "total": sum(counts), "days": len(full),
        "avg": sum(p["count"] for p in full) / len(full) if full else None, "peak": peak,
        "peak_label": f"{peak['day'].day} {BULAN[peak['day'].month - 1]}" if peak else "",
    }
