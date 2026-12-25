"""ai_sanity/memory.py: a run after the first one compares only what is new, and finds the same. The same file is in the template and in EverydayAI-Shield."""
import json

from ai_sanity import engine, memory, rules, runner


def test_a_text_is_compared_once_with_each_pattern():
    m, asked = memory.Memory(), []

    def compare(text):
        asked.append(text)
        return "x" in text
    assert [m.answer("p", t, compare) for t in ("xa", "b", "xa", "b")] == [True, False, True, False] and asked == ["xa", "b"]
    assert m.answer("q", "b", lambda _t: True) is True and m.answer("p", "b", compare) is False and asked == ["xa", "b"]


def test_only_the_texts_of_the_last_two_runs_are_remembered():
    m, asked = memory.Memory(), []
    ask = lambda text: m.answer("p", text, lambda t: asked.append(t) or True)                                    # noqa: E731
    ask("old"), ask("kept")
    m.new_run()
    assert ask("kept") and asked == ["old", "kept"] and len(m) == 2
    m.new_run()
    assert ask("kept") and ask("old") and asked == ["old", "kept", "old"] and len(m) == 2
    m.new_run(), m.new_run()
    assert len(m) == 0


def test_too_many_patterns_are_compared_each_time_and_not_remembered(monkeypatch):
    monkeypatch.setattr(memory, "MAX_PATTERNS", 1)
    m, asked = memory.Memory(), []
    assert [m.answer(p, "t", lambda t: asked.append(t) or True) for p in ("a", "b", "b", "a")] == [True] * 4 and len(asked) == 3


def test_a_second_run_gives_the_same_findings_and_compares_only_what_is_new(tmp_path, monkeypatch):
    def day(*commands):
        (tmp_path / "ai-activity-2026-01-01.jsonl").write_text("".join(json.dumps(
            {"record_id": str(n), "ts": f"2026-01-01T10:{n:02}:00+00:00", "source": "ps7", "tool_type": "pwsh.exe", "command": c, "command_sha1": str(n)}) + "\n" for n, c in enumerate(commands)))
    monkeypatch.setattr(rules, "SHARED", memory.Memory())
    monkeypatch.setattr(engine, "SHARED", rules.SHARED)
    asked, real = [], rules.Pattern.compare
    monkeypatch.setattr(rules.Pattern, "compare", lambda self, text: asked.append(text) or real(self, text))
    tunnel = "cloudflared.exe tunnel --url http://localhost:8080"
    day("git status", tunnel)
    said = lambda r: [(f.signature_id, f.refs) for f in r.findings]                                              # noqa: E731
    first = said(runner.run_folder(tmp_path))
    assert first and asked and len(asked) > 10
    asked.clear()
    assert said(runner.run_folder(tmp_path)) == first and asked == []
    day("git status", tunnel, "git log")
    assert said(runner.run_folder(tmp_path)) == first and set(asked) == {"git log"}


def test_a_changed_pattern_is_another_one():
    one, other = rules.Pattern({"any": ["abc"]}), rules.Pattern({"any": ["abd"]})
    assert one.matches("abc") and not other.matches("abc") and not rules.Pattern({"any": ["abc"], "none": ["c"]}).matches("abc") and not rules.Pattern({"all": ["abc"], "none": ["b"]}).matches("abc")
    assert one.written == rules.Pattern({"any": ["abc"]}).written != rules.Pattern({"all": ["abc"]}).written
