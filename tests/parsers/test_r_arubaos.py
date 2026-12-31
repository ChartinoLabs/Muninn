"""Check ArubaOS parser edge cases using edits to the controller captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "aruba_arubaos"
_BSS = "show ap bss-table details"


def _capture(command: str, case: str = "001") -> str:
    folder = _ROOT / command.replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "path", sorted(_ROOT.glob("*/*/input.txt")), ids=lambda p: p.parent.name
)
def test_unreadable_row(runtime: Muninn, path: Path) -> None:
    """Even a malformed row after the last entry or legend must be reported."""
    command = path.parents[1].name.replace("_", " ")
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("arubaos", command, path.read_text() + "\nunreadable row")


@pytest.mark.parametrize(
    "command", ["show ap database", "show ap database long", "show ap radio-database"]
)
def test_ap_names_and_down_status(runtime: Muninn, command: str) -> None:
    """AP names can repeat with distinct addresses and include spaces."""
    name = "North Hall (AP #3)"
    raw = (
        _capture(command).replace("ap-building-1", name).replace("ap-building-2", name)
    )
    raw = raw.replace("Up ", "Down ", 1)
    aps = runtime.parse("aruba_os", command, raw)["aps"][name]
    assert set(aps) == {"192.168.1.1", "192.168.1.2"}
    assert aps["192.168.1.1"]["status"].startswith("Down ")
    with pytest.raises(ParseError, match="duplicate"):
        runtime.parse("aruba_os", command, raw.replace("192.168.1.2", "192.168.1.1"))


def test_empty_ap_columns(runtime: Muninn) -> None:
    """Distinguish padded empty flags from an ambiguous missing column."""
    command = "show ap database"
    raw = _capture(command).replace("2Sf", "   ", 1)
    ap = runtime.parse("arubaos", command, raw)["aps"]["ap-building-1"]["192.168.1.1"]
    assert "flags" not in ap
    assert ap["switch_ip"] == "192.168.2.2"
    with pytest.raises(ParseError, match="ap-building-1"):
        runtime.parse("arubaos", command, raw.replace("4s           ", "4s  ", 1))


def test_bss_columns(runtime: Muninn) -> None:
    """A shifted AP name must not move the timer, flags, or cluster role."""
    raw = _capture(_BSS, "002").replace("test1-ap", "Office (west) 2")
    bss = runtime.parse("arubaos", _BSS, raw)["bss"]
    first = bss["aa:bb:cc:dd:ee:ff"]
    assert first["ap_name"] == "Office (west) 2"
    assert "in_t_seconds" not in first
    assert first["total_time"] == "9d:11h:29m:4s"
    second = bss["aa:bb:cc:dd:ee:fa"]
    assert "flags" not in second
    assert second["cluster"] == "A"
    with pytest.raises(ParseError, match="aa:bb:cc:dd:ee:fa"):
        runtime.parse("arubaos", _BSS, raw.replace("T          A", "T     A"))


@pytest.mark.parametrize(
    ("command", "old"),
    [(_BSS, "no\n"), ("show inventory", "Yes\n")],
)
def test_invalid_boolean(runtime: Muninn, command: str, old: str) -> None:
    """Reject an unexpected state in a Yes/No field."""
    raw = _capture(command).replace(old, "maybe\n", 1)
    with pytest.raises(ParseError, match="maybe"):
        runtime.parse("arubaos", command, raw)


def test_interface_states(runtime: Muninn) -> None:
    """Keep unfamiliar interface states and associate IPv6 prefixes locally."""
    command = "show ipv6 interface brief"
    raw = _capture(command).replace("up/up", "administratively down/testing", 1)
    entry = runtime.parse("arubaos", command, raw)["interfaces"]["vlan 1"]
    assert entry["status"] == "administratively down"
    assert entry["protocol"] == "testing"
    assert entry["ipv6_addresses"][-1] == "2001::1/64"
    with pytest.raises(ParseError, match="bad-prefix"):
        runtime.parse("arubaos", command, raw.replace("2001::1/64", "bad-prefix"))


def test_arp_total_and_age(runtime: Muninn) -> None:
    """Retain the printed total and distinguish a missing age from a word."""
    command = "show arp"
    raw = _capture(command).replace("  78\n", "  -\n").replace("  19\n", "  never\n")
    result = runtime.parse("arubaos", command, raw)
    assert result["total_entries"] == 2
    entries = result["entries"]
    assert len(entries) == 12
    assert "age_minutes" not in entries["10.13.68.113"]["vlan10"]
    assert entries["10.13.68.114"]["vlan10"]["age_minutes"] == "never"


@pytest.mark.parametrize(
    "path", sorted(_ROOT.glob("*/*/input.txt")), ids=lambda p: p.parent.name
)
def test_controller_prompt(runtime: Muninn, path: Path) -> None:
    """A node prompt and echoed command leave the result unchanged."""
    command = path.parents[1].name.replace("_", " ")
    raw = path.read_text()
    prompt = "(WLC) [mynode] #"
    echo = f"{prompt}{command}\n{raw}\n{prompt}".replace("\n", "\r\n")
    assert runtime.parse("arubaos", command, echo) == runtime.parse(
        "arubaos", command, raw
    )


def test_ap_free_text(runtime: Muninn) -> None:
    """Keep wrapped AP names and names resembling the start of a flag legend."""
    command = "show ap database long"
    name = "Building one west entrance"
    raw = _capture(command).replace("ap-building-1", name + "\n                ")
    raw = raw.replace("ap-building-3", "Flags: 1 = test")
    aps = runtime.parse("arubaos", command, raw)["aps"]
    assert aps[name]["192.168.1.1"]["group"] == "building"
    assert "192.168.1.3" in aps["Flags: 1 = test"]


@pytest.mark.parametrize("missing", ["192.168.2.2", "192.168.2.3"])
def test_ap_controller_columns(runtime: Muninn, missing: str) -> None:
    """Short status text and a flag placeholder must not move a controller IP."""
    command = "show ap database"
    raw = _capture(command).replace("Up 2d:17h:8m:4s", "Down".ljust(15), 1)
    raw = raw.replace("2Sf", "-  ", 1).replace(missing, " " * len(missing), 1)
    entry = runtime.parse("arubaos", command, raw)["aps"]["ap-building-1"][
        "192.168.1.1"
    ]
    assert entry.get("switch_ip") == (None if missing.endswith(".2") else "192.168.2.2")
    assert entry.get("standby_ip") == (
        None if missing.endswith(".3") else "192.168.2.3"
    )


def test_bss_blank_flags_with_aac(runtime: Muninn) -> None:
    """A variable-width AAC suffix belongs to the cluster role."""
    raw = _capture(_BSS, "002").replace("T   T      U", "T          U", 1)
    raw = raw.replace("test1-ap", "Building one west entrance\n    ", 1)
    for address in ("192.168.0.21", "-"):
        edited = raw.replace("192.168.0.21", address)
        entry = runtime.parse("arubaos", _BSS, edited)["bss"]["aa:bb:cc:dd:ee:ff"]
        assert entry["cluster"] == "U"
        assert "flags" not in entry
        assert entry.get("aac_ip") == (None if address == "-" else address)


def test_bss_placeholders(runtime: Muninn) -> None:
    """Missing measurements keep their neighbors, including after a blank timer."""
    raw = _capture(_BSS).replace("5GHz/HE/40MHz", "-GHz/HE/-MHz", 1)
    raw = raw.replace("0        11h:0m:35s", "         -         ", 1)
    entry = runtime.parse("arubaos", _BSS, raw)["bss"]["aa:bb:cc:dd:ee:ff"]
    assert entry["ht_mode"] == "HE"
    assert entry["mtu"] == 1500
    assert (
        not {"band_ghz", "bandwidth_mhz", "in_t_seconds", "total_time"} & entry.keys()
    )


def test_missing_inventory_readings(runtime: Muninn) -> None:
    """Keep reported values in a partially populated sensor row."""
    command = "show inventory"
    raw = _capture(command).replace("25 C", "- C", 1).replace("9070 rpm", "N/A rpm")
    raw = raw.replace("5.921 V", "-- V").replace("1.208 V", "- V")
    raw = (
        raw.replace("0.943V", "-V")
        .replace(" (DDR3 A temp)", "")
        .replace(",Speed Low", "", 1)
    )
    data = runtime.parse("arubaos", command, raw)
    temps = data["temperatures"]["Main Board"]
    assert temps["U24 - Local Temp"] == {"description": "shadow of XLP heatsink"}
    assert temps["J2 - DDR A Temp"] == {"temperature_c": 18}
    assert data["fans"]["0"] == {"voltage_v": 5.831}
    assert data["fans"]["1"] == {"speed_rpm": 9112, "speed": "Low"}
    rails = data["voltages"]["Main Board"]["ispPAC_POWR1014A_A"]
    assert rails["1V2"] == {"nominal_v": 1.2}
    assert rails["VDD SOC"] == {"sense_v": 0.928}


def test_missing_interface_states(runtime: Muninn) -> None:
    """Check both sides of a blank state column and a wrapped interface."""
    command = "show ip interface brief"
    raw = _capture(command).replace("up      up", "down", 1)
    raw = raw.replace("up      up", "        testing", 1)
    raw = raw.replace("vlan 93", "very-long-interface-name-93\n    ")
    raw = raw.replace("vlan 69                    ", "another-long-interface-name ")
    entries = runtime.parse("arubaos", command, raw)["interfaces"]
    assert entries["vlan 1"] == {"protocol": "testing"}
    assert entries["another-long-interface-name"]["ip_address"] == "162.25.53.9"
    entry = entries["very-long-interface-name-93"]
    assert entry["admin"] == "down" and "protocol" not in entry
    command = "show ipv6 interface brief"
    raw = _capture(command).replace("up/up", "idle/n/a", 1)
    raw = raw.replace("up/up  ]", "down/]", 1)
    raw = raw.replace(
        "vlan 991                     [  up/up  ]", "long-interface-name-991 [up/up]"
    )
    entries = runtime.parse("arubaos", command, raw)["interfaces"]
    assert "protocol" not in entries["vlan 1"]
    assert entries["vlan 390"] == {"status": "down"}
    assert (
        entries["long-interface-name-991"]["ipv6_addresses"][-1]
        == "2a01:9e73:433f:109::6/64"
    )


def test_arp_blank_age(runtime: Muninn) -> None:
    """An unresolved binding can lack an age, but needs an interface."""
    command = "show arp"
    raw = (
        _capture(command)
        .replace("24:be:05:28:10:71", "Incomplete")
        .replace(" 78\n", "\n")
    )
    entry = runtime.parse("arubaos", command, raw)["entries"]["10.13.68.113"]["vlan10"]
    assert entry == {"protocol": "Internet", "hardware_address": "Incomplete"}
    with pytest.raises(ParseError, match="10.13.68.113"):
        runtime.parse(
            "arubaos", command, _capture(command).replace("vlan10", "      ", 1)
        )


def test_radio_without_flag_legend(runtime: Muninn) -> None:
    """A symbol note can remain after the flag definitions are removed."""
    command = "show ap radio-database"
    raw, _, legend = _capture(command).partition("Flags:")
    raw = raw.replace("5GHz/132+/HE/20.0", "-GHz/132+/HE/N/A")
    raw += legend[legend.index('"Spectrum"') :]
    ap = runtime.parse("arubaos", command, raw)["aps"]["ap-building-1"]["192.168.1.1"]
    assert ap["radios"]["0"] == {"mode": "AP", "channel": "132+", "ht_type": "HE"}


def test_bss_bad_legend(runtime: Muninn) -> None:
    """A legend prefix alone must not hide a malformed row."""
    raw = _capture(_BSS).replace("aa:bb:", "fm (forward mode): unreadable\naa:bb:", 1)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("arubaos", _BSS, raw)
