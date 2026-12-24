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


def _xconnects(runtime: Muninn, *rows: str) -> dict:
    """Parse extra rows after the one in a real table."""
    output = _capture("show_xconnect_all/004_up").rstrip()
    result = runtime.parse("ios-xe", "show xconnect all", "\n".join([output, *rows]))
    assert list(result["xconnects"]["GigabitEthernet4:200"]) == ["10.0.0.32:200"]
    return result


def test_two_primary_pseudowires(runtime: Muninn) -> None:
    """Both pseudowires of a circuit can be primary, printed before the circuit."""
    rows = [
        "UP pri mpls 10.0.0.33:301                UP ac Gi5:300(Eth VLAN)  UP",
        "IA pri mpls 10.0.0.34:302                SB ac Gi5:300(Eth VLAN)  SB",
    ]
    remotes = _xconnects(runtime, *rows)["xconnects"]["GigabitEthernet5:300"]
    assert {name: row["state"] for name, row in remotes.items()} == {
        "10.0.0.33:301": "UP",
        "10.0.0.34:302": "IA",
    }
    assert remotes["10.0.0.34:302"] == {
        "role": "pri",
        "state": "IA",
        "segment_1": {"type": "mpls", "state": "SB", "peer": "10.0.0.34", "vc_id": 302},
        "segment_2": {
            "type": "ac",
            "state": "SB",
            "encapsulation": "Eth VLAN",
            "interface": "GigabitEthernet5",
            "vlan": 300,
        },
    }
    with pytest.raises(ParseError, match="Duplicate xconnect"):
        _xconnects(runtime, rows[0], rows[0])


def test_vfi_xconnects(runtime: Muninn) -> None:
    """A VFI has one row per peer, all with the same role."""
    rows = [
        f"UP pri  vfi SITE-A                       UP mpls 10.0.0.{host}:300  {state}"
        for host, state in ((33, "UP"), (34, "DN"))
    ]
    remotes = _xconnects(runtime, *rows)["xconnects"]["SITE-A"]
    assert list(remotes) == ["10.0.0.33:300", "10.0.0.34:300"]
    assert remotes["10.0.0.34:300"] == {
        "role": "pri",
        "state": "UP",
        "segment_1": {"type": "vfi", "vfi": "SITE-A", "state": "UP"},
        "segment_2": {"type": "mpls", "peer": "10.0.0.34", "vc_id": 300, "state": "DN"},
    }


@pytest.mark.parametrize(
    "row",
    [
        "UP pri   bd 300                          UP  vfi SITE-A            UP",
        "UP pri  vfi SITE-A                       UP   bd 300               UP",
    ],
)
def test_bridge_domain_xconnect(runtime: Muninn, row: str) -> None:
    """The bridge domain is the key in either order, next to the VFI's own rows."""
    peer = "UP pri  vfi SITE-A                       UP mpls 10.0.0.33:300  UP"
    xconnects = _xconnects(runtime, row, peer)["xconnects"]
    assert list(xconnects["SITE-A"]) == ["10.0.0.33:300"]
    entry = xconnects["bd 300"]["SITE-A"]
    segments = {s["type"]: s for s in (entry["segment_1"], entry["segment_2"])}
    assert segments == {
        "bd": {"type": "bd", "bridge_domain": 300, "state": "UP"},
        "vfi": {"type": "vfi", "vfi": "SITE-A", "state": "UP"},
    }
    assert entry["segment_1"]["type"] == row.split()[2]


def test_unprovisioned_xconnects(runtime: Muninn) -> None:
    """Rows without a circuit are all kept, next to the ones that have one."""
    row = "-- pri unkn Invalid Segment  -- unkn Invalid Segment  --"
    segment = {"type": "unkn", "description": "Invalid Segment"}
    assert (
        _xconnects(runtime, row, row)["xconnects_without_circuit"]
        == [{"role": "pri", "segment_1": segment, "segment_2": segment}] * 2
    )
