"""Generate CredentialGuard toolbar icons (shield + keyhole). Run: python3 scripts/gen_icons.py"""
from pathlib import Path
from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "icons"
SS = 8  # supersampling factor for smooth edges


def shield(size: int) -> Image.Image:
    s = size * SS
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = s * 0.06
    top, bottom, left, right = m, s - m, m * 1.4, s - m * 1.4
    cx = s / 2
    pts = [(cx, top), (right, top + s * 0.14), (right, s * 0.48),
           (cx + (right - cx) * 0.55, s * 0.80), (cx, bottom),
           (cx - (cx - left) * 0.55, s * 0.80), (left, s * 0.48), (left, top + s * 0.14)]
    d.polygon(pts, fill=(29, 78, 216, 255))
    inner = [(cx + (x - cx) * 0.84, top + s * 0.06 + (y - top) * 0.86) for x, y in pts]
    d.polygon(inner, fill=(37, 99, 235, 255))
    # keyhole
    r = s * 0.12
    ky = s * 0.42
    d.ellipse((cx - r, ky - r, cx + r, ky + r), fill=(255, 255, 255, 255))
    d.polygon([(cx - r * 0.55, ky), (cx + r * 0.55, ky), (cx + r * 0.85, s * 0.70), (cx - r * 0.85, s * 0.70)],
              fill=(255, 255, 255, 255))
    return img.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for n in (16, 32, 48, 128):
        shield(n).save(OUT / f"icon{n}.png")
        print("wrote", OUT / f"icon{n}.png")
