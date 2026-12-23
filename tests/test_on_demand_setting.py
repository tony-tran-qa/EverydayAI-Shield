import on_demand_setting as s


def cfg(**own):
    return {"checks": {"download_guard": {"severity": "HIGH", **own}}}


def test_is_on_needs_the_guard_enabled_and_the_scan_not_off():
    assert s.is_on(cfg(enabled=True, on_demand_scan="auto")) is True
    assert s.is_on(cfg(enabled=True, on_demand_scan="always")) is True
    assert s.is_on(cfg(enabled=True)) is True                                   # default is auto
    assert s.is_on(cfg(enabled=True, on_demand_scan="off")) is False
    assert s.is_on(cfg(enabled=True, on_demand_scan="nonsense")) is False
    assert s.is_on(cfg(enabled=False, on_demand_scan="auto")) is False
    assert s.is_on(cfg()) is False and s.is_on({}) is False and s.is_on({"checks": {"download_guard": 5}}) is False


def test_switching_on_enables_the_guard_and_turns_a_scan_that_was_off_to_auto():
    c = cfg(enabled=False, on_demand_scan="off")
    changes = s.set_on(c, True)
    assert c["checks"]["download_guard"]["enabled"] is True and c["checks"]["download_guard"]["on_demand_scan"] == "auto"
    assert changes == {"download_guard.enabled": (False, True), "download_guard.on_demand_scan": ("off", "auto")}
    assert s.is_on(c)


def test_switching_on_keeps_always_and_changes_nothing_that_is_already_on():
    c = cfg(enabled=True, on_demand_scan="always")
    assert s.set_on(c, True) == {} and c["checks"]["download_guard"]["on_demand_scan"] == "always"


def test_switching_on_when_the_scan_key_is_missing_only_enables_the_guard():
    c = cfg(enabled=False)
    assert s.set_on(c, True) == {"download_guard.enabled": (False, True)} and "on_demand_scan" not in c["checks"]["download_guard"]


def test_switching_off_turns_only_the_scan_off_and_the_rest_of_the_guard_keeps_running():
    c = cfg(enabled=True, on_demand_scan="auto", keys="x")
    assert s.set_on(c, False) == {"download_guard.on_demand_scan": ("auto", "off")}
    assert c["checks"]["download_guard"]["enabled"] is True and c["checks"]["download_guard"]["keys"] == "x" and not s.is_on(c)
    assert s.set_on(c, False) == {}


def test_a_config_without_a_guard_block_gets_a_minimal_one_when_switched_on_and_nothing_when_off():
    c = {}
    assert s.set_on(c, False) == {} and c == {}
    changes = s.set_on(c, True)
    assert c == {"checks": {"download_guard": {"severity": "HIGH", "enabled": True}}} and "download_guard (added)" in changes
    assert s.is_on(c)


def test_the_state_in_words():
    assert s.state({}) == s.state(cfg(enabled=True, on_demand_scan="off"), "Normal") == "off"
    assert s.state(cfg(enabled=False), "Normal") == "guard off"
    assert s.state(cfg(enabled=True, on_demand_scan="always"), "Passive Mode") == "always"
    assert [s.state(cfg(enabled=True), m) for m in ("", "Normal", "Passive Mode")] == ["waiting", "active", "paused"]
    assert set(s.STATUS) == {"guard off", "off", "always", "paused", "active", "waiting"}
    assert s.menu_text(cfg(enabled=True), "Passive Mode") == s.FULL_NAME + ": paused" and s.menu_text(cfg(enabled=False), "Passive Mode") == s.FULL_NAME


def test_wanted_does_not_look_at_the_guard():
    assert s.wanted(cfg(enabled=False)) and not s.wanted(cfg(enabled=True, on_demand_scan="off")) and not s.wanted({"checks": {"download_guard": 5}})


def test_active_means_the_same_as_in_the_engine():
    from download_guard import engines
    assert s.ACTIVE_MODE == engines.ACTIVE_MODE
