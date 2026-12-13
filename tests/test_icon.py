"""Tests for the program icon: files are valid and the tray image shows the logo plus a status dot."""

import importlib.util
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent

# The large source PNG is git-ignored (see .gitignore), so a fresh clone or CI has only the .ico.
needs_logo = pytest.mark.skipif(
    not (ROOT / "icon_img" / "EverydayAI.png").exists(),
    reason="icon_img/EverydayAI.png is git-ignored and not in this checkout",
)


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_gui", ROOT / "everydayai-shield.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ico_file_is_valid():
    with Image.open(ROOT / "icon_img" / "EverydayAI-Shield.ico") as ico:
        assert (32, 32) in ico.info.get("sizes", set())


@needs_logo
def test_logo_png_is_square():
    with Image.open(ROOT / "icon_img" / "EverydayAI.png") as png:
        assert png.size[0] == png.size[1]


@needs_logo
def test_tray_image_is_logo_with_status_dot(shield):
    img = shield.create_tray_image("#00ff00", 64)
    assert img.size == (64, 64) and img.mode == "RGBA"
    r = max(4, int(64 * 0.22))
    centre = (64 - r - 1, 64 - r - 1)
    assert img.getpixel(centre)[:3] == (0, 255, 0)


@needs_logo
def test_status_color_changes_only_the_dot(shield):
    green = shield.create_tray_image("#00ff00", 64)
    red = shield.create_tray_image("#ff0000", 64)
    assert green.getpixel((8, 8)) == red.getpixel((8, 8))
    assert green.getpixel((55, 55)) != red.getpixel((55, 55))


def test_falls_back_to_shield_when_logo_missing(shield, monkeypatch):
    shield._logo_image.cache_clear()
    monkeypatch.setattr(shield, "ICON_PNG", ROOT / "icon_img" / "does-not-exist.png")
    img = shield.create_tray_image("red", 64)
    assert img.size == (64, 64)
    shield._logo_image.cache_clear()


def test_fallback_shield_takes_the_status_colour(shield, monkeypatch):
    shield._logo_image.cache_clear()
    monkeypatch.setattr(shield, "ICON_PNG", ROOT / "icon_img" / "does-not-exist.png")
    green = shield.create_tray_image("#00ff00", 64)
    red = shield.create_tray_image("#ff0000", 64)
    assert green.getpixel((32, 32))[:3] == (0, 255, 0)
    assert red.getpixel((32, 32))[:3] == (255, 0, 0)
    shield._logo_image.cache_clear()
