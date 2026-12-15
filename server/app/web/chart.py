"""Geometri chart batang bertumpuk untuk SVG di template, tanpa library JS."""
from __future__ import annotations

import math

BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]
LEFT, RIGHT, TOP, BOTTOM = 56, 8, 12, 28
GAP = 2  # celah antar segmen dan antar batang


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


def _seg(x: float, w: float, y0: float, y1: float, r: float) -> str:
    """Persegi dari y1 (atas) sampai y0 (bawah); r > 0 membulatkan ujung atas."""
    r = min(r, w / 2, y0 - y1)
    if r <= 0:
        return f"M{x:.1f},{y0:.1f}V{y1:.1f}H{x + w:.1f}V{y0:.1f}Z"
    return (f"M{x:.1f},{y0:.1f}V{y1 + r:.1f}Q{x:.1f},{y1:.1f} {x + r:.1f},{y1:.1f}"
            f"H{x + w - r:.1f}Q{x + w:.1f},{y1:.1f} {x + w:.1f},{y1 + r:.1f}V{y0:.1f}Z")


def stacked(days: list, series: dict[str, list[int | None]], names: dict[str, str], w: int = 920, h: int = 220) -> dict:
    """days: tanggal dari yang terlama; series: {kunci: [jumlah atau None per hari]}, ditumpuk sesuai urutan."""
    keys = list(series)
    totals = [sum(series[k][i] or 0 for k in keys) for i in range(len(days))]
    top, step = _nice_max(max(totals, default=0))
    plot_w, plot_h = w - LEFT - RIGHT, h - TOP - BOTTOM
    base = TOP + plot_h
    band = plot_w / max(1, len(days))
    bw = max(1.0, min(24.0, band - GAP))
    bars = []
    for i, d in enumerate(days):
        x = LEFT + i * band
        bx = x + (band - bw) / 2
        vals = [(k, series[k][i]) for k in keys]
        filled = [k for k, v in vals if v]
        y, segs = float(base), []
        for k, v in vals:
            if not v:
                continue
            y0 = y - (GAP if segs else 0)
            y1 = min(y0 - 1, y - v / top * plot_h)
            segs.append({"key": k, "path": _seg(bx, bw, y0, y1, 2 if k == filled[-1] else 0)})
            y = y1
        parts = [f"{names[k]} {angka(v)}" for k, v in vals if v is not None]
        label = f"{d.day} {BULAN[d.month - 1]} {d.year}: " + (", ".join(parts) if parts else "tidak ada data")
        bars.append({"x": round(x, 1), "w": round(band, 1), "segs": segs, "label": label})
    return {
        "w": w, "h": h, "left": LEFT, "right": w - RIGHT, "base": base, "bars": bars,
        "yticks": [{"y": round(base - v / top * plot_h, 1), "label": singkat(v)}
                   for v in (step * k for k in range(int(round(top / step)) + 1))],
        "xticks": [{"x": round(LEFT + i * band + band / 2, 1), "label": f"{d.day} {BULAN[d.month - 1]}"}
                   for i, d in enumerate(days) if d.day == 1],
        "has_data": any(totals), "series": keys,
    }
