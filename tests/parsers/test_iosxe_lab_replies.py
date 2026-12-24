"""IOS-XE rows seen on devices, checked by editing the existing captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(case: str) -> str:
    return (_ROOT / case / "input.txt").read_text()


def test_supply_without_input_power(runtime: Muninn) -> None:
    """An empty bay keeps its status, without a PID, serial or wattage."""
    output = (
        "SW  PID                 Serial#     Status           Sys Pwr  PoE Pwr  Watts\n"
        "--  ------------------  ----------  ---------------  -------  -------  -----\n"
        "1B  Unknown             Unknown     No Input Power   Bad      Bad      Unknown"
    )
    result = runtime.parse("ios-xe", "show environment power", output)
    assert result["power_supplies"] == {
        "1B": {"status": "No Input Power", "sys_pwr": "Bad", "poe_pwr": "Bad"}
    }


@pytest.mark.parametrize("command", ["connections", "connections brief"])
def test_no_sxp_connections_by_family(runtime: Muninn, command: str) -> None:
    """Some releases name the address family when there are no connections."""
    output = _capture("show_cts_sxp_connections/004_disabled").replace(
        "no SXP Connections", "no SXP IPv4 Connections"
    )
    assert "SXP IPv4" in output
    result = runtime.parse("ios-xe", f"show cts sxp {command}", output)
    assert result["connections"] == {}


def test_unreadable_supply_fan(runtime: Muninn) -> None:
    """A row that is neither a fan nor a supply fan still raises."""
    output = _capture("show_environment_fan/003_supplies_only")
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xe", "show environment fan", output.replace("FAN PS-1 is", "FAN ?")
        )


@pytest.mark.parametrize("state", ["running", "not running"])
@pytest.mark.parametrize("after_duration", [True, False])
def test_sxp_hold_timer(runtime: Muninn, state: str, after_duration: bool) -> None:
    """A peer that never connects can have a hold timer line."""
    output = _capture("show_cts_sxp_connections/005_peer_down")
    row = next(line for line in output.splitlines() if "Duration since" in line)
    timer = f"Hold timer is {state}"
    rows = [row, timer] if after_duration else [timer, row]
    result = runtime.parse(
        "ios-xe",
        "show cts sxp connections",
        output.replace(row, "\n".join(rows)),
    )
    entry = result["connections"]["10.34.0.2"]["10.34.0.1"]
    assert entry["hold_timer"] == state
    assert entry["duration"] == "0:00:00:41"


def test_no_sxp_connections_under_family_headings(runtime: Muninn) -> None:
    """Each family heading can be followed by a message instead of a table."""
    output = _capture("show_cts_sxp_connections/003_families").split("===")[0]
    for family in ("IPv4", "IPv6"):
        output += (
            f"=== {family} SXP Connections ===\n"
            f"There are no SXP {family} Connections.\n\n"
        )
    result = runtime.parse("ios-xe", "show cts sxp connections", output)
    assert result["families"] == {
        "IPv4": {"connections": {}},
        "IPv6": {"connections": {}},
    }


def test_xconnect_with_pseudowire_first(runtime: Muninn) -> None:
    """The key is the attachment circuit, whichever segment it is."""
    output = _capture("show_xconnect_all/004_up")
    circuit, pseudowire = "ac Gi4:200(Eth VLAN)", "mpls 10.0.0.32:200"
    swapped = (
        output.replace(circuit, "@")
        .replace(pseudowire, circuit)
        .replace("@", pseudowire)
    )
    command = "show xconnect all"
    before = runtime.parse("ios-xe", command, output)["xconnects"]
    after = runtime.parse("ios-xe", command, swapped)["xconnects"]
    (name, roles) = next(iter(before.items()))
    assert after[name]["pri"]["segment_1"] == roles["pri"]["segment_2"]
    assert after[name]["pri"]["segment_2"] == roles["pri"]["segment_1"]


def test_unprovisioned_xconnects(runtime: Muninn) -> None:
    """Rows without a circuit are all kept, next to the ones that have one."""
    output = _capture("show_xconnect_all/004_up").rstrip()
    row = "-- pri unkn Invalid Segment  -- unkn Invalid Segment  --"
    result = runtime.parse("ios-xe", "show xconnect all", f"{output}\n{row}\n{row}")
    segment = {"type": "unkn", "description": "Invalid Segment"}
    assert (
        result["xconnects_without_circuit"]
        == [{"role": "pri", "segment_1": segment, "segment_2": segment}] * 2
    )
    assert list(result["xconnects"]) == ["GigabitEthernet4:200"]
