#!/usr/bin/env python3
"""Generate Hunter's original application icon (PNG/ICO/SVG) with Pillow.

The artwork is deterministic and requires no network access. Run from the
repository root:

    python scripts/generate-icon.py
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image, ImageChops, ImageDraw, ImageFilter


ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
MASTER = 1024
SCALE = 2
N = MASTER * SCALE


def s(value: float) -> int:
    return round(value * SCALE)


def rgba(hex_color: str, alpha: int = 255) -> tuple[int, int, int, int]:
    value = hex_color.lstrip("#")
    return (int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16), alpha)


def background() -> Image.Image:
    yy, xx = np.mgrid[0:N, 0:N].astype(np.float32)
    u = xx / (N - 1)
    v = yy / (N - 1)
    t = np.clip(u * 0.30 + v * 0.70, 0.0, 1.0)
    top = np.array([10, 25, 47], dtype=np.float32)
    bottom = np.array([9, 52, 65], dtype=np.float32)
    rgb = top * (1.0 - t[..., None]) + bottom * t[..., None]

    distance = np.sqrt((u - 0.50) ** 2 + (v - 0.49) ** 2)
    glow = np.exp(-((distance / 0.34) ** 2)) * 0.46
    glow_color = np.array([30, 148, 164], dtype=np.float32)
    rgb = rgb * (1.0 - glow[..., None]) + glow_color * glow[..., None]

    # A restrained diagonal sheen keeps the background from looking flat.
    sheen = np.clip(1.0 - np.abs((u + v) - 0.86) / 0.18, 0.0, 1.0) * 0.055
    rgb = rgb + np.array([100, 225, 235], dtype=np.float32) * sheen[..., None]
    arr = np.empty((N, N, 4), dtype=np.uint8)
    arr[..., :3] = np.clip(rgb, 0, 255).astype(np.uint8)
    arr[..., 3] = 255
    return Image.fromarray(arr, "RGBA")


def rounded_gradient(
    rect: tuple[int, int, int, int],
    radius: int,
    start: tuple[int, int, int],
    end: tuple[int, int, int],
    horizontal: bool = False,
) -> tuple[Image.Image, tuple[int, int]]:
    x0, y0, x1, y1 = (s(v) for v in rect)
    width, height = x1 - x0, y1 - y0
    if horizontal:
        t = np.linspace(0.0, 1.0, width, dtype=np.float32)[None, :]
    else:
        t = np.linspace(0.0, 1.0, height, dtype=np.float32)[:, None]
    a = np.array(start, dtype=np.float32)
    b = np.array(end, dtype=np.float32)
    rgb = a * (1.0 - t[..., None]) + b * t[..., None]
    arr = np.empty((height, width, 4), dtype=np.uint8)
    arr[..., :3] = np.clip(rgb, 0, 255).astype(np.uint8)
    arr[..., 3] = 255
    layer = Image.fromarray(arr, "RGBA")
    mask = Image.new("L", (width, height), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [0, 0, width - 1, height - 1], radius=s(radius), fill=255
    )
    layer.putalpha(mask)
    return layer, (x0, y0)


def rotate_square(layer: Image.Image) -> Image.Image:
    return layer.rotate(45, resample=Image.Resampling.BICUBIC, expand=True)


def add_shadow(
    canvas: Image.Image,
    shape: Image.Image,
    position: tuple[int, int],
    blur: float,
    dx: float,
    dy: float,
    opacity: float = 0.60,
) -> None:
    pad = s(72)
    padded_alpha = Image.new("L", (shape.width + pad * 2, shape.height + pad * 2), 0)
    padded_alpha.paste(shape.getchannel("A"), (pad, pad))
    alpha = padded_alpha.filter(ImageFilter.GaussianBlur(s(blur)))
    alpha = alpha.point(lambda value: round(value * opacity))
    shadow = Image.new("RGBA", padded_alpha.size, (2, 8, 23, 255))
    shadow.putalpha(alpha)
    canvas.alpha_composite(
        shadow,
        (position[0] + s(dx) - pad, position[1] + s(dy) - pad),
    )


def combine(layer: Image.Image, position: tuple[int, int], canvas: Image.Image) -> None:
    shadow_shape = Image.new("RGBA", layer.size, (2, 8, 23, 255))
    shadow_shape.putalpha(layer.getchannel("A"))
    add_shadow(canvas, shadow_shape, position, 20, 0, 16, 0.55)
    canvas.alpha_composite(layer, position)


def draw_png() -> tuple[Image.Image, list[str]]:
    canvas = background()

    # Faint dotted measurement grid, clipped later by the rounded-square mask.
    dots = Image.new("RGBA", (N, N), (0, 0, 0, 0))
    draw = ImageDraw.Draw(dots)
    for y in range(128, 897, 64):
        for x in range(128, 897, 64):
            if ((x - 128) // 64 + (y - 128) // 64) % 2 == 0:
                r = s(4.2)
                draw.ellipse(
                    [s(x) - r, s(y) - r, s(x) + r, s(y) + r],
                    fill=rgba("#99F6E4", 24),
                )
    canvas.alpha_composite(dots)

    # Broken scope arcs behind the monogram.
    ring = Image.new("RGBA", (N, N), (0, 0, 0, 0))
    draw = ImageDraw.Draw(ring)
    radius = 358
    bbox = [s(512 - radius), s(512 - radius), s(512 + radius), s(512 + radius)]
    for start, end in [(192, 252), (282, 342), (12, 72), (102, 162)]:
        draw.arc(bbox, start=start, end=end, fill=rgba("#67E8F9", 62), width=s(10))
    for x0, y0, x1, y1 in [(512, 104, 512, 140), (920, 512, 884, 512), (512, 920, 512, 884), (104, 512, 140, 512)]:
        draw.line([s(x0), s(y0), s(x1), s(y1)], fill=rgba("#7DD3FC", 78), width=s(9))
    canvas.alpha_composite(ring)

    # Stylised H: two ice-white rails bridged by a cyan scan bar.
    left_bar = rounded_gradient((236, 258, 360, 766), 62, (249, 253, 255), (196, 231, 241))
    right_bar = rounded_gradient((664, 258, 788, 766), 62, (249, 253, 255), (196, 231, 241))
    combine(*left_bar, canvas)
    combine(*right_bar, canvas)

    bridge = rounded_gradient((334, 452, 690, 572), 60, (45, 212, 191), (56, 189, 248), horizontal=True)
    combine(*bridge, canvas)

    # Amber detection lens: a dark-rimmed rotated square with a focused dot.
    outer_side = 160
    outer_layer, _ = rounded_gradient((0, 0, outer_side, outer_side), 42, (6, 19, 34), (8, 32, 49))
    outer = rotate_square(outer_layer)
    outer_pos = (N // 2 - outer.width // 2, N // 2 - outer.height // 2)
    outer_shadow = Image.new("RGBA", outer.size, (2, 8, 23, 255))
    outer_shadow.putalpha(outer.getchannel("A"))
    add_shadow(canvas, outer_shadow, outer_pos, 26, 0, 14, 0.58)
    canvas.alpha_composite(outer, outer_pos)

    inner_side = 130
    inner_layer, _ = rounded_gradient((0, 0, inner_side, inner_side), 33, (255, 215, 104), (255, 111, 55))
    # Slight diagonal makes the amber gradient richer than a pure vertical fill.
    inner_arr = np.asarray(inner_layer).copy()
    yy, xx = np.mgrid[0 : inner_arr.shape[0], 0 : inner_arr.shape[1]].astype(np.float32)
    diagonal = np.clip((xx / max(1, inner_arr.shape[1] - 1) * 0.38 + yy / max(1, inner_arr.shape[0] - 1) * 0.62), 0, 1)
    top = np.array([255, 220, 111], dtype=np.float32)
    bottom = np.array([255, 105, 50], dtype=np.float32)
    rgb = top * (1 - diagonal[..., None]) + bottom * diagonal[..., None]
    inner_arr[..., :3] = np.clip(rgb, 0, 255).astype(np.uint8)
    inner_layer = Image.fromarray(inner_arr, "RGBA")
    inner_layer.putalpha(Image.new("L", inner_layer.size, 0))
    mask = Image.new("L", inner_layer.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [0, 0, inner_layer.width - 1, inner_layer.height - 1], radius=s(33), fill=255
    )
    inner_layer.putalpha(mask)
    inner = rotate_square(inner_layer)
    inner_pos = (N // 2 - inner.width // 2, N // 2 - inner.height // 2)
    canvas.alpha_composite(inner, inner_pos)

    lens = Image.new("RGBA", (N, N), (0, 0, 0, 0))
    draw = ImageDraw.Draw(lens)
    cx, cy = N // 2, N // 2
    r_outer = s(35)
    draw.ellipse([cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer], fill=rgba("#081827"))
    r_core = s(16)
    draw.ellipse([cx - r_core, cy - r_core, cx + r_core, cy + r_core], fill=rgba("#FFE8A6"))
    r_glint = s(5)
    draw.ellipse(
        [cx - r_core - s(4) - r_glint, cy - r_core - s(5) - r_glint, cx - r_core - s(4) + r_glint, cy - r_core - s(5) + r_glint],
        fill=rgba("#FFFDF4", 190),
    )
    canvas.alpha_composite(lens)

    # Clip all artwork to the app-icon rounded square.
    mask = Image.new("L", (N, N), 0)
    ImageDraw.Draw(mask).rounded_rectangle([s(56), s(56), s(968), s(968)], radius=s(224), fill=255)
    canvas.putalpha(ImageChops.multiply(canvas.getchannel("A"), mask))

    border = Image.new("RGBA", (N, N), (0, 0, 0, 0))
    ImageDraw.Draw(border).rounded_rectangle(
        [s(56), s(56), s(968), s(968)],
        radius=s(224),
        outline=rgba("#7DE8E1", 96),
        width=s(10),
    )
    border.putalpha(ImageChops.multiply(border.getchannel("A"), mask))
    canvas.alpha_composite(border)

    master = canvas.resize((MASTER, MASTER), Image.Resampling.LANCZOS)
    dot_rows: list[str] = []
    for y in range(128, 897, 64):
        for x in range(128, 897, 64):
            if ((x - 128) // 64 + (y - 128) // 64) % 2 == 0:
                dot_rows.append(f'    <circle cx="{x}" cy="{y}" r="4.2"/>')
    return master, dot_rows


def svg_source(dots: list[str]) -> str:
    return "\n".join(
        [
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" role="img" aria-labelledby="title desc">',
            "  <title id=\"title\">Hunter</title>",
            "  <desc id=\"desc\">深色圆角方块内的冰白 H、青色扫描桥和琥珀色聚焦菱形。</desc>",
            "  <defs>",
            '    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">',
            '      <stop offset="0" stop-color="#0A192F"/>',
            '      <stop offset="0.58" stop-color="#0B2638"/>',
            '      <stop offset="1" stop-color="#093441"/>',
            "    </linearGradient>",
            '    <radialGradient id="glow" cx="0.5" cy="0.49" r="0.48">',
            '      <stop offset="0" stop-color="#1E94A4" stop-opacity="0.42"/>',
            '      <stop offset="0.55" stop-color="#1E94A4" stop-opacity="0.12"/>',
            '      <stop offset="1" stop-color="#1E94A4" stop-opacity="0"/>',
            "    </radialGradient>",
            '    <linearGradient id="bar" x1="0" y1="0" x2="0" y2="1">',
            '      <stop offset="0" stop-color="#F9FDFF"/>',
            '      <stop offset="1" stop-color="#C4E7F1"/>',
            "    </linearGradient>",
            '    <linearGradient id="bridge" x1="0" y1="0" x2="1" y2="0">',
            '      <stop offset="0" stop-color="#2DD4BF"/>',
            '      <stop offset="1" stop-color="#38BDF8"/>',
            "    </linearGradient>",
            '    <linearGradient id="amber" x1="0.08" y1="0" x2="0.92" y2="1">',
            '      <stop offset="0" stop-color="#FFDC6F"/>',
            '      <stop offset="1" stop-color="#FF6932"/>',
            "    </linearGradient>",
            '    <filter id="shadow" x="-30%" y="-30%" width="160%" height="170%">',
            '      <feDropShadow dx="0" dy="16" stdDeviation="18" flood-color="#020817" flood-opacity="0.56"/>',
            "    </filter>",
            '    <filter id="diamondShadow" x="-40%" y="-40%" width="180%" height="190%">',
            '      <feDropShadow dx="0" dy="14" stdDeviation="18" flood-color="#020817" flood-opacity="0.62"/>',
            "    </filter>",
            '    <clipPath id="clip"><rect x="56" y="56" width="912" height="912" rx="224"/></clipPath>',
            "  </defs>",
            '  <g clip-path="url(#clip)">',
            '    <rect width="1024" height="1024" fill="url(#bg)"/>',
            '    <rect width="1024" height="1024" fill="url(#glow)"/>',
            '    <g fill="#99F6E4" opacity="0.095">',
            *dots,
            "    </g>",
            '    <g fill="none" stroke="#67E8F9" stroke-width="10" opacity="0.24">',
            '      <path d="M 161.7 437.6 A 358 358 0 0 1 401.4 171.6"/>',
            '      <path d="M 586.4 161.8 A 358 358 0 0 1 852.5 401.4"/>',
            '      <path d="M 862.2 586.4 A 358 358 0 0 1 622.6 852.5"/>',
            '      <path d="M 437.6 862.2 A 358 358 0 0 1 171.5 622.6"/>',
            "    </g>",
            '    <g stroke="#7DD3FC" stroke-width="9" opacity="0.30" stroke-linecap="round">',
            '      <path d="M512 104V140 M920 512H884 M512 920V884 M104 512H140"/>',
            "    </g>",
            '    <g filter="url(#shadow)">',
            '      <rect x="236" y="258" width="124" height="508" rx="62" fill="url(#bar)"/>',
            '      <rect x="664" y="258" width="124" height="508" rx="62" fill="url(#bar)"/>',
            '      <rect x="334" y="452" width="356" height="120" rx="60" fill="url(#bridge)"/>',
            "    </g>",
            '    <g filter="url(#diamondShadow)">',
            '      <rect x="432" y="432" width="160" height="160" rx="42" fill="#081827" transform="rotate(45 512 512)"/>',
            "    </g>",
            '    <rect x="447" y="447" width="130" height="130" rx="33" fill="url(#amber)" transform="rotate(45 512 512)"/>',
            '    <circle cx="512" cy="512" r="35" fill="#081827"/>',
            '    <circle cx="512" cy="512" r="16" fill="#FFE8A6"/>',
            '    <circle cx="499" cy="496" r="5" fill="#FFFDF4" opacity="0.75"/>',
            '    <rect x="61" y="61" width="902" height="902" rx="219" fill="none" stroke="#7DE8E1" stroke-opacity="0.375" stroke-width="10"/>',
            "  </g>",
            "</svg>",
            "",
        ]
    )


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    master, dots = draw_png()
    (ASSETS / "hunter.svg").write_text(svg_source(dots), encoding="utf-8", newline="\n")

    for size in (256, 128, 64, 32):
        image = master.resize((size, size), Image.Resampling.LANCZOS)
        image.save(ASSETS / f"hunter-{size}.png", format="PNG", optimize=True)

    ico_base = master.resize((256, 256), Image.Resampling.LANCZOS)
    ico_base.save(
        ASSETS / "hunter.ico",
        format="ICO",
        sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)],
    )
    print(f"Generated icon assets in {ASSETS}")


if __name__ == "__main__":
    main()
