"""Карточка-изображение (шаблон Pillow, без генерации картинок нейросетью)."""
import os
import pathlib

from PIL import Image, ImageDraw, ImageFont

from .config import ROOT

FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
]
COLORS = {"CRITICAL": (192, 0, 0), "HIGH": (230, 120, 0), "MEDIUM": (200, 170, 0)}


def _font(size):
    for f in FONT_CANDIDATES:
        if pathlib.Path(f).exists():
            return ImageFont.truetype(f, size)
    return ImageFont.load_default()


def _wrap(draw, text, font, width, max_lines=6):
    words, lines, cur = text.split(), [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if draw.textlength(t, font=font) <= width:
            cur = t
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        while lines and draw.textlength(lines[-1] + "…", font=font) > width:
            lines[-1] = lines[-1][:-1]
        lines[-1] += "…"
    return lines


def render(card, out_path):
    W, H = 1200, 630
    img = Image.new("RGB", (W, H), (20, 24, 32))
    d = ImageDraw.Draw(img)
    sev = (card.get("severity") or "").upper()
    band = COLORS.get(sev, (80, 80, 90))
    if card.get("kev"):  # эксплуатируется прямо сейчас — всегда красная полоса
        band = (170, 20, 20)
    d.rectangle([0, 0, W, 110], fill=band)
    tag = ("KEV · " if card.get("kev") else "") + (sev or "CVSS")
    score = f"CVSS {card['cvss']}" if card.get("cvss") is not None else ""
    count = card.get("count") or 1
    if count > 1:
        left = f"{count} уязвимостей"
    else:
        left = str(card.get("cve") or card.get("software") or "")
    d.text((40, 30), f"{left}   {tag}", font=_font(44), fill=(255, 255, 255))
    # список CVE под заголовком, если их несколько
    cves = card.get("cves") or []
    if len(cves) > 1:
        line = ", ".join(cves[:6]) + (f" и ещё {len(cves)-6}" if len(cves) > 6 else "")
        d.text((40, 92), line[:96], font=_font(22), fill=(220, 225, 235))

    y = 130
    for line in _wrap(d, card.get("headline", ""), _font(38), W - 80, max_lines=2):
        d.text((40, y), line, font=_font(38), fill=(255, 255, 255))
        y += 48

    y = max(y + 12, 210)
    for line in _wrap(d, card.get("summary", ""), _font(26), W - 80, max_lines=6):
        d.text((40, y), line, font=_font(26), fill=(210, 215, 225))
        y += 34

    risk = _wrap(d, "Риск: " + card.get("risk", ""), _font(24), W - 80, max_lines=2)
    fix = _wrap(d, "Исправление: " + card.get("fix", ""), _font(24), W - 80, max_lines=2)
    y = H - 60 - 30 * (len(risk) + len(fix))
    for line in risk:
        d.text((40, y), line, font=_font(24), fill=(255, 210, 120))
        y += 30
    for line in fix:
        d.text((40, y), line, font=_font(24), fill=(150, 230, 170))
        y += 30
    d.text((40, H - 40), score + "  ·  источник: NVD / CISA KEV", font=_font(22), fill=(150, 160, 175))
    out_path = pathlib.Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # Релей Cloudflare рвёт запросы с телом больше ~25 КБ, поэтому
    # уменьшаем разрешение и качество, пока файл не влезет в лимит.
    limit = int(os.environ.get("CARD_MAX_BYTES", "22000"))
    for width in (1000, 900, 800, 700, 600, 500):
        scaled = img.resize((width, int(H * width / W)), Image.LANCZOS)
        for quality in (80, 70, 60, 50, 45):
            scaled.save(out_path, "JPEG", quality=quality, optimize=True)
            if out_path.stat().st_size <= limit:
                return out_path
    return out_path
