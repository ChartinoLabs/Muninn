"""Exercise IOS-XE redundancy, bootstrap, SmartPower, SDM, and link edge cases."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "number"),
    [
        ("show_redundancy_linecard_all/001_slots", 4),
        ("show_redundancy_interchassis/001_connected", 6),
        ("show_redundancy_interchassis_100/001_connecting", 12),
        ("show_rom-mon_switch_1_R0/001_release", 2),
        ("show_rom-monitor_0/001_slot", 4),
        ("show_sdm_prefer_custom/001_proposed", 18),
        ("show_smartpower_categories/001_levels", 5),
        ("show_smartpower_domain/001_domain", 5),
        ("show_smartpower_level_current_children/001_peers", 51),
        ("show_smartpower_usage/001_switches", 2),
        ("show_smartpower_version/001_enabled", 2),
        ("show_stackwise-virtual_switch_1_link/001_ready", 15),
    ],
)
def test_bad_or_duplicate_row(runtime: Muninn, case: str, number: int) -> None:
    """Identify the offending line even when valid rows precede it."""
    command = case.split("/")[0].replace("_", " ")
    lines = _capture(case).splitlines()
    for extra in (lines[number - 1], "unreadable row"):
        output = "\n".join([*lines[:number], extra, *lines[number:]])
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", command, output)
        assert extra.strip() in str(exc.value)


def test_interchassis_groups(runtime: Muninn) -> None:
    """A down member can lack monitoring details and application states."""
    first = _capture("show_redundancy_interchassis/001_connected")
    second = _capture("show_redundancy_interchassis_100/001_connecting")
    down = second.split("    mLACP state:")[0].replace("CONNECTING", "DOWN")
    result = runtime.parse("iosxe", "show redundancy interchassis", down + first)
    groups = result["groups"]
    assert groups["100"]["members"]["99.1.1.2"] == {"name": "Router", "status": "DOWN"}
    assert groups["4294967295"]["members"]["88.1.1.2"]["status"] == "CONNECTED"


def test_smartpower_missing_reading(runtime: Muninn) -> None:
    """Keep zero watts distinct from an unavailable reading."""
    raw = _capture("show_smartpower_level_current_children/001_peers")
    output = raw.replace("545.0", "N/A", 1)
    data = runtime.parse("iosxe", "show smartpower level current children", output)
    assert data["children"]["Peer1-topo1-ott-1"] == {"level": 10}
    assert data["children"]["Peer1-topo1-ott-2"]["value_watts"] == 0.0


def test_child_without_name(runtime: Muninn) -> None:
    """An interface cannot silently become the name of a peer."""
    raw = _capture("show_smartpower_level_current_children/001_peers")
    with pytest.raises(ParseError, match="Tw1/0/1"):
        runtime.parse(
            "iosxe",
            "show smartpower level current children",
            raw.replace("Tw1.0.1 ", "", 1),
        )


@pytest.mark.parametrize(
    "case", ["show_sdm_prefer/001_custom", "show_stackwise-virtual_link/001_basic"]
)
def test_released_reports(runtime: Muninn, case: str) -> None:
    """Keep accepting preambles and trailing explanatory text on released forms."""
    command = case.split("/")[0].replace("_", " ")
    raw = _capture(case)
    edited = f"Switch#\n{raw}\nThese numbers are typical for L2 and IPv4 features."
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, raw
    )


def test_switch_link_incomplete_status(runtime: Muninn) -> None:
    """A down port may have no protocol state."""
    raw = _capture("show_stackwise-virtual_switch_1_link/001_ready")
    for status in ("D", "D --", "-- R"):
        output = raw.replace("26 U R", f"26 {status}")
        result = runtime.parse("iosxe", "show stackwise-virtual switch 1 link", output)
        ports = result["switches"]["1"]["ports"]
        expected = (
            {"protocol_status": "R"} if status == "-- R" else {"link_status": "D"}
        )
        assert ports["HundredGigabitEthernet1/0/26"] == expected


def test_linecard_sparse_columns(runtime: Muninn) -> None:
    """Two multiword states must not consume a slot when mode is blank."""
    raw = _capture("show_redundancy_linecard_all/001_slots")
    output = raw.replace("Active     Stdby", "Admin Down Stdby").replace("Primary", "")
    slot = runtime.parse("iosxe", "show redundancy linecard all", output)["slots"]["9"]
    assert slot == {
        "lc_group": "0",
        "my_state": "Admin Down",
        "peer_state": "Stdby Warm",
        "peer_slot": "0",
        "role": "Active",
    }


@pytest.mark.parametrize(
    ("missing", "key"),
    [("80.1.3.2", "next_hop"), ("TenGigabitEthernet0/0/1", "interface")],
)
def test_sparse_icrm_path(runtime: Muninn, missing: str, key: str) -> None:
    """An ICRM path column can be independently absent."""
    raw = _capture("show_redundancy_interchassis/001_connected")
    before, _, after = raw.rpartition(missing)
    command = "show redundancy interchassis"
    expected = runtime.parse("iosxe", command, raw)["neighbors"]
    del expected["88.1.1.2"][key]
    output = before + " " * len(missing) + after
    assert runtime.parse("iosxe", command, output)["neighbors"] == expected


@pytest.mark.parametrize(
    ("case", "value", "field"),
    [
        ("show_rom-monitor_0/001_slot", "16.12(2r)", "version"),
        ("show_rom-mon_switch_1_R0/001_release", "RELEASE SOFTWARE (P)", "software"),
        ("show_smartpower_domain/001_domain", "43440", "port"),
        ("show_smartpower_version/001_enabled", "Enabled", "status"),
        ("show_smartpower_version/001_enabled", "3.5.1", "smartpower_specification"),
    ],
)
def test_missing_fields(runtime: Muninn, case: str, value: str, field: str) -> None:
    """Omit placeholders without dropping other banner or configuration values."""
    command = case.split("/")[0].replace("_", " ")
    raw = _capture(case)
    expected = runtime.parse("iosxe", command, raw)
    del expected[field]
    assert runtime.parse("iosxe", command, raw.replace(value, "NA")) == expected


@pytest.mark.parametrize("command", ["show rom-monitor 0", "show rom-mon switch 1 R0"])
def test_rom_pipe(runtime: Muninn, command: str) -> None:
    """A filter cannot be part of the slot or process."""
    raw = _capture("show_rom-monitor_0/001_slot")
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe", command + "|i", raw.replace("show rom-monitor 0", command + "|i")
        )


def test_sparse_categories(runtime: Muninn) -> None:
    """A filled label or absent color must not shift the feature mapping."""
    raw = _capture("show_smartpower_categories/001_levels")
    output = raw.replace("Full        Red", "PowerSavingXRed").replace(
        "High        Red", "High           "
    )
    levels = runtime.parse("iosxe", "show smartpower categories", output)["levels"]
    assert levels["10"]["label"] == "PowerSavingX"
    assert levels["10"]["color"] == "Red"
    assert levels["9"] == {"label": "High", "feature_mapping": "SmartLED"}


def test_sparse_usage(runtime: Muninn) -> None:
    """Keep readings and classifications aligned on sparse and wrapped rows."""
    raw = _capture("show_smartpower_usage/001_switches")
    name = "distribution-switch-building-west"
    output = raw.replace("switch-1", name + "\n" + " " * 8)
    output = output.replace("30.0 (W)", "N/A", 1).replace("consumer", " " * 8, 2)
    output = output.replace("  actual", "", 1)
    full = "a" * 25
    output = output.replace("switch-3".ljust(25), full)
    usage = runtime.parse("iosxe", "show smartpower usage", output)["usage"]
    assert usage[full]["usage_watts"] == 213.0
    assert usage[name] == {}
    assert usage["switch-2"] == {"usage_watts": 213.0, "measurement_type": "actual"}


def test_sparse_children(runtime: Muninn) -> None:
    """Separate blank readings and blank levels from numeric zeroes."""
    raw = _capture("show_smartpower_level_current_children/001_peers")
    output = raw.replace("0.0   (W)", "", 1).replace("10     60.0", "       60.0", 1)
    children = runtime.parse("iosxe", "show smartpower level current children", output)[
        "children"
    ]
    assert children["Tw1.0.1"] == {"interface": "TwoGigabitEthernet1/0/1", "level": 0}
    assert children["SEPC4143CB008F7"] == {
        "interface": "TwoGigabitEthernet1/0/2",
        "value_watts": 60.0,
    }


def test_long_child_names(runtime: Muninn) -> None:
    """A name can meet the level column or push it to a continuation line."""
    raw = _capture("show_smartpower_level_current_children/001_peers")
    name = "distribution-switch-west".ljust(25, "1")
    for suffix in ("", "-access\n" + " " * 37):
        output = raw.replace("Tw1.0.1".ljust(25), name + suffix)
        children = runtime.parse(
            "iosxe", "show smartpower level current children", output
        )["children"]
        assert children[name + suffix.strip()]["level"] == 0


@pytest.mark.parametrize(
    ("case", "prefix"),
    [
        ("show_redundancy_interchassis/001_connected", "Monitor mode: "),
        ("show_redundancy_interchassis/001_connected", "mLACP state: "),
        ("show_rom-mon_switch_1_R0/001_release", "Compiled "),
        ("show_smartpower_domain/001_domain", "Port      : "),
        ("show_smartpower_version/001_enabled", "IOS Version: "),
    ],
)
def test_duplicate_after_placeholder(runtime: Muninn, case: str, prefix: str) -> None:
    """A placeholder does not free the same label for a second value."""
    raw = _capture(case)
    command = case.split("/")[0].replace("_", " ")
    output = raw.replace(prefix, prefix + "--\n" + prefix, 1)
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", command, output)
    assert prefix in str(exc.value)
