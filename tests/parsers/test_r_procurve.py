"""ProCurve edge cases based on captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "hp_procurve"


def _capture(command: str) -> str:
    return next((_ROOT / command.replace(" ", "_")).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command", sorted(path.name.replace("_", " ") for path in _ROOT.glob("show_*"))
)
def test_invalid_row(runtime: Muninn, command: str) -> None:
    """Report unreadable rows even after a valid table or detail section."""
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("procurve", command, _capture(command) + "\nbad row")


def test_port_state(runtime: Muninn) -> None:
    """Read a different state with no media settings and reject a bad flag."""
    command = "show interfaces brief"
    output = _capture(command).replace("Down   .", "Idle   .")
    status = runtime.parse("aruba_procurve", command, output)["interfaces"]["51"]
    assert status == {
        "intrusion_alert": False,
        "enabled": True,
        "status": "Idle",
        "flow_control": "off",
    }
    with pytest.raises(ParseError, match="Odd"):
        runtime.parse("procurve", command, output.replace("Yes", "Odd", 1))


def test_proxy_arp_columns(runtime: Muninn) -> None:
    """Keep the local flag in its column when the standard flag is blank."""
    command = "show ip"
    output = _capture(command).replace("Yes Yes", "    No")
    entry = runtime.parse("procurve", command, output)["vlans"]["DEFAULT_VLAN"]
    assert "proxy_arp_std" not in entry
    assert entry["proxy_arp_local"] is False


def test_vlan_alias(runtime: Muninn) -> None:
    """Read the ArubaOS-Switch table under both command spellings."""
    output = _capture("show vlan")
    singular = runtime.parse("procurve", "show vlan", f"sw# show vlan\n{output}")
    plural = runtime.parse("procurve", "show vlans", f"sw# show vlans\n{output}")
    assert singular == plural
    assert plural["vlans"]["105"]["name"] == "AP_Management"


def test_version_stamp(runtime: Muninn) -> None:
    """Accept other releases and require the switch image stamp."""
    output = _capture("show version").replace("WC.16.05.0007", "KB.16.10.0020")
    result = runtime.parse(
        "procurve", "show version", output.replace("Primary", "Secondary")
    )
    assert result["image_stamp"]["version"] == "KB.16.10.0020"
    assert result["active_boot_rom"] == "Secondary"
    with pytest.raises(ParseError, match="image stamp"):
        runtime.parse("procurve", "show version", output[output.index("Boot Image:") :])


def test_parallel_routes(runtime: Muninn) -> None:
    """Preserve another path and reject an exact duplicate."""
    command = "show ip route"
    output = _capture(command)
    row = next(line for line in output.splitlines() if "0.0.0.0/0" in line)
    second = row.replace("10.11.11.254", "10.11.11.253")
    result = runtime.parse("procurve", command, output + "\n" + second)
    assert [p["gateway"] for p in result["routes"]["0.0.0.0/0"]] == [
        "10.11.11.254",
        "10.11.11.253",
    ]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("procurve", command, output + "\n" + row)


def test_neighbor_keys(runtime: Muninn) -> None:
    """Keep two remote ports on a chassis and reject duplicate identities."""
    command = "show lldp info remote-device"
    output = _capture(command)
    row = next(line for line in output.splitlines() if "mgt0" in line)
    result = runtime.parse(
        "procurve", command, output + "\n" + row.replace("mgt0", "mgt1")
    )
    assert set(result["neighbors"]["7"]["bcf310-1f8b40"]) == {"mgt0", "mgt1"}
    with pytest.raises(ParseError, match="duplicate"):
        runtime.parse("procurve", command, output + "\n" + row)


def test_long_trunk(runtime: Muninn) -> None:
    """A trunk can be longer than the Port heading in the final column."""
    output = _capture("show arp").replace("Trk1", "Trk12")
    entries = runtime.parse("procurve", "show arp", output)["entries"]
    assert entries["10.11.12.13"]["001eb2-a45f78"]["port"] == "Trk12"


def test_compact_proxy_arp(runtime: Muninn) -> None:
    """A two-letter standard flag need not be padded before the local flag."""
    output = _capture("show ip").replace("Yes Yes", "No Yes")
    entry = runtime.parse("procurve", "show ip", output)["vlans"]["DEFAULT_VLAN"]
    assert entry["proxy_arp_std"] is False
    assert entry["proxy_arp_local"] is True


def test_missing_final_columns(runtime: Muninn) -> None:
    """Keep the MAC binding and learning mode without their final values."""
    command = "show mac-address"
    output = _capture(command).replace("Trk1", "    ", 1)
    macs = runtime.parse("procurve", command, output)["vlans"]["17"]
    assert macs["500000-260000"] == {}
    command = "show port-security"
    output = _capture(command).replace("Enabled", "", 1)
    ports = runtime.parse("procurve", command, output)["interfaces"]
    assert ports["1"] == {"learn_mode": "Continuous"}


def test_unit_placeholders(runtime: Muninn) -> None:
    """Omit unavailable measurements even when their unit is printed."""
    command = "show vsf detail"
    output = _capture(command).replace("10%", "--%").replace("333,513,216", "N/A")
    member = runtime.parse("procurve", command, output)["members"]["1"]
    assert (
        "cpu_utilization_percent" not in member and "memory_total_bytes" not in member
    )
    command = "show lldp info remote-device detail"
    output = _capture(command).replace("17.5 W", "- W")
    entry = runtime.parse("procurve", command, output)["neighbors"]["7"][
        "bcf310-1f8b40"
    ]["mgt0"]
    assert "power_requested_w" not in entry["med"]
    assert "pd_requested_power_watts" not in entry["poe_plus"]


@pytest.mark.parametrize("number", ["-", ""])
def test_optional_image_number(runtime: Muninn, number: str) -> None:
    """The boot fields stay separate when the image number is unavailable."""
    output = _capture("show version").replace("570", number)
    data = runtime.parse("procurve", "show version", output)
    assert "number" not in data["image_stamp"] and data["boot_image"] == "Primary"


def test_system_columns_and_wrap(runtime: Muninn) -> None:
    """Only a full text column wraps, and the next field may follow one space."""
    output = _capture("show system")
    indent = "\n" + " " * 23
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse(
            "procurve",
            "show system",
            output.replace("John Smith", "John Smith" + indent + "bad row"),
        )
    location = "A" * 54 + " "
    output = output.replace("Downtown DC2", location + indent + "Rack: 7")
    output = output.replace("K.15.06.0017         Base", "K.15.06.001700000000 Base")
    data = runtime.parse("procurve", "show system", output)
    assert data["system_location"] == location + "Rack: 7"
    assert data["base_mac_address"] == "7446a0-41a56f"


def test_buffer_columns(runtime: Muninn) -> None:
    """Blank or unavailable statistics stay with the right pool and owner."""
    command = "show tech buffers"
    output = _capture(command).replace("4168", "    ", 1)
    output = output.replace(
        "(null)   1b215600       3    01/01/90 00:00:00",
        "         1b215600       -    --",
        1,
    )
    pool = runtime.parse("procurve", command, output)["slots"]["1"]["buffer_pool"]
    assert "free" not in pool and pool["allocated"] == 232
    assert pool["owners"]["1b215600"] == {}
    assert pool["owners"]["1b1f7900"]["owner_name"] == "tagentConsole"
    output = (
        output[: output.index("Allocation statistics")]
        + output[output.index("Slot 2") :]
    )
    slots = runtime.parse("procurve", command, output)["slots"]
    assert "owners" not in slots["1"]["buffer_pool"]
    assert "owners" in slots["2"]["buffer_pool"]


@pytest.mark.parametrize(
    ("command", "boundary"),
    [
        ("show cdp neighbors detail", "-" * 78),
        ("show lldp info remote-device detail", "-" * 78),
        ("show tech buffers", "Crash Log Uninitialized"),
        ("show tech buffers", "No Saved Crash Information"),
    ],
)
def test_garbage_after_section(runtime: Muninn, command: str, boundary: str) -> None:
    """Report the offending row when it follows a separator or status."""
    output = _capture(command).replace(boundary, boundary + "\nbad row", 1)
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("procurve", command, output)


def test_bad_footer_and_ruler(runtime: Muninn) -> None:
    """Reject extra data after the legend or under an unlabeled column."""
    command = "show interfaces brief"
    output = next((_ROOT / "show_interfaces_brief").glob("002_*/input.txt")).read_text()
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("procurve", command, output + "\nbad row")
    output = output.replace("---- ---- -----\n", "---- ---- ----- ---\n")
    with pytest.raises(ParseError, match="ruler"):
        runtime.parse("procurve", command, output)


def test_counter_duplicate_with_placeholder(runtime: Muninn) -> None:
    """Reject repeated labels even when the repeated count is unavailable."""
    command = "show tech buffers"
    output = _capture(command).replace("rxSeq       =      42342", "txSeq = -")
    with pytest.raises(ParseError, match="duplicate message counter"):
        runtime.parse("procurve", command, output)
