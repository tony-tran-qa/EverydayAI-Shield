"""Tests for the program icon: the .ico is valid, the app takes its header logo and tray image from it,
and the tray image shows the logo plus a status dot."""

import importlib.util
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
ICO = ROOT / "icon_img" / "EverydayAI-Shield.ico"
MISSING = ROOT / "icon_img" / "does-not-exist.ico"


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_gui", ROOT / "everydayai-shield.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def no_icon(shield, monkeypatch):
    shield._logo_image.cache_clear()
    monkeypatch.setattr(shield, "ICON_ICO", MISSING)
    yield
    shield._logo_image.cache_clear()


def frame(size):
    with Image.open(ICO) as ico:
        ico.size = (size, size)
        return ico.convert("RGBA")


def test_ico_file_has_the_usual_sizes():
    with Image.open(ICO) as ico:
        assert {(16, 16), (32, 32), (64, 64), (256, 256)} <= set(ico.info.get("sizes", set()))


def test_icon_is_a_red_shield_with_a_white_e():
    img = frame(64)
    r, g, b, _ = img.getpixel((14, 40))
    assert r - b > 100 and r > 180                  # red shield body
    box = [img.getpixel((x, y))[:3] for x in range(19, 45) for y in range(19, 45)]
    white = sum(1 for p in box if min(p) > 215) / len(box)
    assert white > 0.2                              # the white E is large in the middle


def test_shield_fills_the_icon_frame():
    for size in (32, 64, 256):
        alpha = frame(size).getchannel("A")
        top, bottom = alpha.point(lambda v: 255 if v > 40 else 0).getbbox()[1::2]
        assert (bottom - top) / size > 0.93         # maximised: the earlier icon used about 82%


def test_spares_of_the_other_icons_are_kept():
    for name in ("EverydayAI-Shield_ori.ico", "EverydayAI-Shield_purple.ico"):
        spare = ROOT / "icon_img" / name
        if not spare.exists():
            pytest.skip(f"{name} is a local spare and is not in this checkout")
        assert spare.read_bytes() != ICO.read_bytes()


def test_design_image_is_square_when_present():
    ref = ROOT / "icon_img" / "EverydayAI-Shield.png"
    if not ref.exists():
        pytest.skip("icon_img/EverydayAI-Shield.png is git-ignored and not in this checkout")
    with Image.open(ref) as png:
        assert png.size[0] == png.size[1]


def test_logo_comes_from_the_ico(shield):
    shield._logo_image.cache_clear()
    img = shield._logo_image(30)
    assert img.size == (30, 30) and img.mode == "RGBA"
    r, g, b, _ = shield._logo_image(64).getpixel((14, 40))
    assert r - b > 100   # red shield body
    shield._logo_image.cache_clear()


def test_tray_image_is_logo_with_status_dot(shield):
    img = shield.create_tray_image("#00ff00", 64)
    assert img.size == (64, 64) and img.mode == "RGBA"
    r = max(4, int(64 * 0.22))
    centre = (64 - r - 1, 64 - r - 1)
    assert img.getpixel(centre)[:3] == (0, 255, 0)


def test_status_color_changes_only_the_dot(shield):
    green = shield.create_tray_image("#00ff00", 64)
    red = shield.create_tray_image("#ff0000", 64)
    assert green.getpixel((8, 8)) == red.getpixel((8, 8))
    assert green.getpixel((55, 55)) != red.getpixel((55, 55))


def test_header_logo_is_none_without_pillow_tk(shield, monkeypatch):
    monkeypatch.setattr(shield, "ImageTk", None)
    assert shield.header_logo(30) is None


def test_header_logo_is_none_when_icon_missing(shield, no_icon):
    assert shield.header_logo(30) is None


def test_falls_back_to_shield_when_logo_missing(shield, no_icon):
    img = shield.create_tray_image("red", 64)
    assert img.size == (64, 64)


def test_fallback_shield_takes_the_status_colour(shield, no_icon):
    green = shield.create_tray_image("#00ff00", 64)
    red = shield.create_tray_image("#ff0000", 64)
    assert green.getpixel((32, 32))[:3] == (0, 255, 0)
    assert red.getpixel((32, 32))[:3] == (255, 0, 0)
