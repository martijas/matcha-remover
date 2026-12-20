"""
Draws the Matcha Remover icon (green shield with a white check mark) and
saves it as a multi-size .ico. Run at build time by matcha_remover.spec, so
no binary image has to live in the repository.

    python packaging/make_icon.py build/icon.ico
"""
from __future__ import annotations

import os
import sys


def make_icon(path: str) -> str:
    from PIL import Image, ImageDraw   # Pillow is a build-time-only dependency

    size = 512                          # draw big, let Pillow downscale
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    # Shield: rounded top, pointed bottom.
    green, dark = (26, 127, 55, 255), (17, 99, 41, 255)
    top, left, right, bottom = 40, 70, size - 70, size - 30
    mid = size // 2
    shield = [(left, top + 60), (mid, top), (right, top + 60),
              (right, 280), (mid, bottom), (left, 280)]
    d.polygon(shield, fill=dark)
    inset = [(x + (12 if x < mid else -12 if x > mid else 0), y + (14 if y < 200 else -10 if y == bottom else 0))
             for x, y in shield]
    d.polygon(inset, fill=green)

    # Check mark.
    d.line([(165, 265), (230, 335), (355, 190)], fill="white", width=48, joint="curve")

    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    img.save(path, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    return path


if __name__ == "__main__":
    print(make_icon(sys.argv[1] if len(sys.argv) > 1 else os.path.join("build", "icon.ico")))
