#!/usr/bin/env python3
"""Generate ARJO Hash icons: glossy black rounded square, vivid red hash
mark with gold rim and dots. Flat 2D, distinct, no white anywhere
(verified after rendering)."""
from PIL import Image, ImageDraw
import os

OUT = os.path.join(os.path.dirname(__file__), '..', 'assets')
S = 1024  # supersample, downscale for smooth edges


def rounded(draw, box, radius, fill):
    draw.rounded_rectangle(box, radius=radius, fill=fill)


def render():
    img = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Glossy black body (dark warm black, never white)
    rounded(d, [24, 24, S - 24, S - 24], 210, (18, 13, 10, 255))
    # Gold rim
    d.rounded_rectangle([24, 24, S - 24, S - 24], radius=210,
                        outline=(212, 160, 32, 255), width=14)
    # Gloss highlight: translucent gold, not white
    gloss = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(gloss)
    gd.ellipse([-260, -420, 760, 340], fill=(255, 190, 60, 46))
    mask = Image.new('L', (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([24, 24, S - 24, S - 24],
                                           radius=210, fill=255)
    gloss.putalpha(Image.composite(gloss.getchannel('A'),
                                   Image.new('L', (S, S), 0), mask))
    img.alpha_composite(gloss)
    d = ImageDraw.Draw(img)
    # Bold red hash (#) mark: two slanted verticals, two horizontals.
    red = (214, 31, 44, 255)
    dark_red = (120, 8, 16, 255)
    gold = (240, 190, 64, 255)
    # Slanted vertical bars (parallelograms)
    for x in (360, 580):
        d.polygon([(x + 60, 190), (x + 170, 190), (x + 110, 834), (x, 834)],
                  fill=red, outline=dark_red, width=8)
    # Horizontal bars with gold edge
    for y in (380, 580):
        rounded(d, [220, y, 804, y + 96], 40, red)
        d.rounded_rectangle([220, y, 804, y + 96], radius=40,
                            outline=dark_red, width=8)
        rounded(d, [248, y + 18, 776, y + 40], 11, (255, 120, 90, 255))
    # Gold dots in the four hash cells' corners for identity at small size
    for cx, cy in ((512, 512),):
        d.ellipse([cx - 34, cy - 34, cx + 34, cy + 34], fill=gold)
        d.ellipse([cx - 15, cy - 15, cx + 15, cy + 15], fill=(146, 102, 10, 255))
    return img


def main():
    os.makedirs(OUT, exist_ok=True)
    base = render()
    for size in (512, 256, 128, 64, 48):
        icon = base.resize((size, size), Image.LANCZOS)
        # No-white law: fail loudly if any near-white opaque pixel sneaks in.
        px = icon.convert('RGBA').getdata()
        bad = sum(1 for r, g, b, a in px
                  if a > 200 and r > 240 and g > 240 and b > 240)
        assert bad == 0, f'icon-{size} has {bad} near-white pixels'
        icon.save(os.path.join(OUT, f'icon-{size}.png'))
        print(f'icon-{size}.png ok, near-white pixels: 0')


if __name__ == '__main__':
    main()
