"""What counts as a key or a personal number. The values are put together here, so that no text in this file looks like a real one."""
import pytest

import secret_shapes as shapes

A36 = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
KEYS = {"Anthropic API key": "sk-" + "ant-" + "api03-" + "x" * 30, "OpenAI API key": "sk-" + "proj-" + "y" * 40, "GitHub token": "gh" + "p_" + A36, "GitHub fine-grained token": "github" + "_pat_" + "z" * 60,
        "npm token": "np" + "m_" + A36, "AWS access key id": "AK" + "IA" + "ABCDEFGHIJKLMNOP", "Google API key": "AI" + "za" + "S" * 35, "Slack token": "xo" + "xb-" + "1234567890-abcdef"}
VISA = "4111" + "1111" * 3


def test_only_the_ends_of_a_long_key_are_shown():
    assert [shapes.mask(v) for v in ("", "hunter2-secret", "x" * 19, "abcdefghijklmnopqrst")] == ["***", "***", "***", "abcd...qrst"]


@pytest.mark.parametrize("kind", KEYS)
def test_each_kind_of_key_is_found_once_and_never_shown(kind):
    found = shapes.keys(f"export KEY={KEYS[kind]}\n")
    assert found == [(kind, KEYS[kind][:4] + "..." + KEYS[kind][-4:])] and set(KEYS) == {k for k, _shape in shapes.KEYS}


def test_all_kinds_in_one_text():
    assert [k for k, _h in shapes.keys("\n".join(KEYS.values()))] == list(KEYS) and shapes.personal(" ".join(KEYS.values())) == []


@pytest.mark.parametrize("text", ["", None, "hello world", "sk-short", "ghp_tooshort", "AKIA123", "npm_abc", "xakia" + "abcdefghijklmnop", "sk-" + "a" * 31])
def test_other_text_has_no_key(text):
    assert shapes.keys(text) == []


@pytest.mark.parametrize("text, kind", [
    ("-----BEGIN " + "RSA PRIVATE KEY-----\nMII", "Private key"), ("-----BEGIN " + "PRIVATE KEY-----", "Private key"), ("-----BEGIN " + "ENCRYPTED PRIVATE KEY-----", "Private key"),
    ("password = Sup3rSecret99", "Password"), ('"PWD": "Sup3rSecret99"', "Password"), ("passwd:abcdefgh", "Password"),
    ("SSN 123-45-6789 on file", "Social security number (US)"), ("SIN 130 692 544", "Social insurance number (Canada)"), ("130-692-544.", "Social insurance number (Canada)"),
    (VISA, "Card number"), ("4111 1111 1111 1111", "Card number"), ("5555-5555-5555-4444", "Card number"), ("3782 822463 10005", "Card number"), ("6011111111111117", "Card number"), ("2223003122003222", "Card number"),
    ("9999 4111111111111112, 4111111111111111", "Card number")])
def test_personal_things_are_named_by_kind_only(text, kind):
    assert shapes.personal(text) == [kind]


@pytest.mark.parametrize("text", ["", None, "call 226-929-8890", "password", "password = ${DB_PASSWORD}", "password: <your password>", "pwd=%PASSWORD%", 'pwd = "$secret_value"', "password = short", "12-34-5678", "000-12-3456",
                                  "666-12-3456", "912-34-5678", "123-00-4567", "123-45-0000", "1123-45-6789", "123-45-67890", "130 692 545", "130 692-544", "830 692 544 1", "4111111111111112", "14111111111111111", "41111111111111111234",
                                  "id-4111111111111111-x", "000 000 000", "-----BEGIN CERTIFICATE-----"])
def test_ordinary_text_is_not_personal(text):
    assert shapes.personal(text) == []


def test_the_check_digit():
    assert [n for n in ("0", "", "18", "26", "34", "42", "59", "67", "75", "83", "91", "19", "130692544", "130692545") if shapes.adds_up(n)] == ["18", "26", "34", "42", "59", "67", "75", "83", "91", "130692544"]
