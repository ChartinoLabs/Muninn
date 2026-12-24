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


def test_ldp_password_source(runtime: Muninn) -> None:
    """The middle column names where the password comes from."""
    output = _capture("show_mpls_ldp_discovery_all_detail/001_timers")
    row = "Password: not required, none, in use"
    assert row in output
    result = runtime.parse(
        "ios-xe",
        "show mpls ldp discovery all detail",
        output.replace(row, "Password: required, fallback, in use", 1),
    )
    assert "'source': 'fallback'" in str(result)


def test_no_local_binding(runtime: Muninn) -> None:
    """A prefix that only the neighbor advertises has no local label."""
    output = _capture("show_mpls_ldp_bindings_all/001_multiple_vrfs")
    row = next(line for line in output.splitlines() if "local binding:" in line)
    result = runtime.parse(
        "ios-xe",
        "show mpls ldp bindings all",
        output.replace(row, "        no local binding", 1),
    )
    first = next(iter(next(iter(result.values())).values()))
    assert "local_label" not in first


def test_unreadable_supply_fan(runtime: Muninn) -> None:
    """A row that is neither a fan nor a supply fan still raises."""
    output = _capture("show_environment_fan/003_supplies_only")
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xe", "show environment fan", output.replace("FAN PS-1 is", "FAN ?")
        )
