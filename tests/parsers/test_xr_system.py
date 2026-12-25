"""IOS-XR command variants and row validation based on captured output."""

from pathlib import Path

import pytest

from muninn import FeatureNotEnabledError, Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "cisco_iosxr"


def _capture(command: str) -> str:
    return next(
        (_ROOT / command.replace(" ", "_").replace("/", "_")).glob("001_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show event manager environment",
        "show event manager policy available user",
        "show event manager policy registered",
        "show im dampening",
        "show im database brief location all",
        "show im dampening interface TenGigE0/1/0/0",
        "show sdr detail",
        "show variables system",
        "show watchdog memory-state",
        "show placement program all",
        "show subscriber session all summary",
        "show vrrp statistics",
        "show tcp detail pcb all",
        "show lpts pfib hardware police",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """An unreadable row must include the offending text in the error."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("ios-xr", command, _capture(command) + "\nbroken row")


def test_dampening_disabled(runtime: Muninn) -> None:
    """ShowImDampeningIntf golden_output3 reports a disabled feature."""
    output = (
        "Mon Oct 12 06:03:36.737 BST\nGigabitEthernet0/2/0/8\nDampening not enabled"
    )
    with pytest.raises(FeatureNotEnabledError, match="Dampening not enabled"):
        runtime.parse("ios-xr", "show im dampening interface Gi0/2/0/8", output)


def test_down_interface(runtime: Muninn) -> None:
    """Keep both VLAN IDs and allow unfamiliar state text."""
    raw = _capture("show interface detail").replace("administratively down", "down")
    raw = raw.replace("2nd VLAN Id 10", "2nd VLAN Id 23")
    entry = runtime.parse("ios-xr", "show interface Gi0/0/0/0.10 detail", raw)[
        "interfaces"
    ]["GigabitEthernet0/0/0/0.10"]
    assert entry["interface_state"] == "down"
    assert (entry["vlan_id"], entry["second_vlan_id"]) == (10, 23)


def test_duplicate_flow(runtime: Muninn) -> None:
    """The same flow can have a separate policer on another NPU."""
    command = "show lpts pfib hardware police"
    raw = _capture(command)
    row = raw.splitlines()[-1]
    data = runtime.parse("ios-xr", command, raw + "\n" + row[:-1] + "1")
    assert set(data["nodes"]["0/RP0/CPU0"]["flow_types"]["PM-TWAMP"]) == {"0", "1"}
    with pytest.raises(ParseError, match="PM-TWAMP"):
        runtime.parse("ios-xr", command, raw + "\n" + row)


@pytest.mark.parametrize(
    ("command", "variant"),
    [
        (
            "show watchdog memory-state",
            "show watchdog memory-state Location 0/RP0/CPU0",
        ),
        (
            "show event manager policy available user",
            "show event manager policy available",
        ),
        (
            "show event manager policy registered",
            "show event manager policy registered user",
        ),
    ],
)
def test_command_variants(runtime: Muninn, command: str, variant: str) -> None:
    """Arguments do not add unprinted values to a result."""
    raw = _capture(command)
    assert runtime.parse("ios-xr", command, raw) == runtime.parse(
        "ios-xr", variant, raw
    )


@pytest.mark.parametrize("suffix", ["detail", "summary"])
def test_released_interfaces(runtime: Muninn, suffix: str) -> None:
    """Both spellings retain the released parser's tolerance for extra lines."""
    command = f"show interface {suffix}"
    raw = _capture(command)
    expected = runtime.parse("ios-xr", command, raw)
    edited = raw.replace("ALL TYPES", "all types") + "\n  Additional status line"
    for noun in ("interface", "interfaces"):
        assert runtime.parse("ios-xr", f"show {noun} {suffix}", edited) == expected


@pytest.mark.parametrize("scope", ["Gi0/0/0/0", "Gi0/0/0/0 22"])
def test_unproven_vrrp_forms(runtime: Muninn, scope: str) -> None:
    """The sole statistics capture has no interface or group scope."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "ios-xr", f"show vrrp {scope} statistics", _capture("show vrrp statistics")
        )


def test_partial_connection(runtime: Muninn) -> None:
    """A second VRF can use the same control block without establishment details."""
    command = "show tcp detail pcb all"
    raw = _capture(command)
    prefix = raw.partition("Pak Prio:")[0].replace("ESTAB", "CLOSED")
    partial = "\n".join(s for s in prefix.splitlines() if "Established at" not in s)
    data = runtime.parse(
        "ios-xr", command, raw + "\n" + partial.replace("0x60000000", "0x60000001")
    )
    entry = data["vrfs"]["0x60000001"]["0x00007f553800d8f8"]
    assert entry["connection_state"] == "CLOSED"
    assert "established_at" not in entry
    assert "timers" not in entry


def test_environment_wrap(runtime: Muninn) -> None:
    """Keep a value wrapped under its name and omit an unavailable number."""
    cmd = "show event manager environment"
    name = "_long_event_environment_variable_name"
    raw = _capture(cmd).replace("1   _eem_show_platform", f"-   {name}\n")
    assert runtime.parse("ios-xr", cmd, raw)["variables"][name] == {
        "value": "EEM script test message 1"
    }


def test_available_policy_placeholder(runtime: Muninn) -> None:
    """Preserve the file even if its creation time is unavailable."""
    cmd = "show event manager policy available user"
    raw = _capture(cmd).replace("Tue Sep 14 15:10:07 2021", "--")
    files = runtime.parse("ios-xr", cmd, raw)["policies"]["user"]
    assert files["eem_cli_exec_file.tcl"] == {"number": 1}


def test_blank_trap(runtime: Muninn) -> None:
    """A blank trap must not take the last word from the event."""
    cmd = "show event manager policy registered"
    raw = _capture(cmd).replace("Off", "   ").replace("maxrun 20.000", "maxrun -")
    policy = runtime.parse("ios-xr", cmd, raw)["policies"]["user"][
        "tm_watchdog_cli.tcl"
    ]
    assert policy["event_type"] == "timer watchdog"
    assert "trap" not in policy and "maxrun" not in policy


def test_dampening_wrap(runtime: Muninn) -> None:
    """A long name and absent suppression must not consume another row."""
    cmd = "show im dampening"
    name = "HundredGigabitEthernet0/0/0/0.100"
    raw = _capture(cmd).replace("GigabitEthernet0/0/0/0", name + "\n")
    entries = runtime.parse("ios-xr", cmd, raw.replace("629 NO", "629"))["interfaces"]
    assert entries[name] == {"penalty": 629}
    assert entries["GigabitEthernet0/0/0/1"]["suppression"] == "YES"


def test_dampening_countdown(runtime: Muninn) -> None:
    """A protocol can lack either its countdown or the underlying state."""
    cmd = "show im dampening interface TenGigE0/1/0/0"
    raw = (
        _capture(cmd)
        .replace("42s  remaining", "")
        .replace("remaining        Down", "remaining", 1)
    )
    raw = raw.replace("Penalty 1625", "Penalty --")
    entry = runtime.parse("ios-xr", cmd, raw)["interfaces"]["TenGigabitEthernet0/1/0/0"]
    assert "penalty" not in entry
    assert entry["protocols"]["ipv6"]["ipv6"]["underlying_state"] == "Down"
    assert "underlying_state" not in entry["protocols"]["ipv4"]["ipv4"]


def test_database_columns(runtime: Muninn) -> None:
    """Blank MTU and views leave the counts and the next node intact."""
    cmd = "show im database brief location all"
    raw = _capture(cmd).replace("8000 12 13 GDP|LDP|L3P|OWN", "     12 13", 1)
    nodes = runtime.parse("ios-xr", cmd, raw)["nodes"]
    assert nodes["0/2/CPU0"]["interfaces"]["FI0/2/CPU0"] == {
        "handle": "0x08000008",
        "state": "up",
        "p_count": 12,
        "c_count": 13,
    }
    assert nodes["0/RP1/CPU0"]["interfaces"]["FI0/2/CPU0"]["mtu"] == 8000


def test_sdr_partner(runtime: Muninn) -> None:
    """Keep a lone redundancy state and permit an SDR without inventory."""
    cmd = "show sdr detail"
    raw = _capture(cmd).replace("Primary    0/RSP1/CPU0", "Primary")
    extra = raw.partition("SDR Inventory")[0].replace("Owner", "standby")
    sdrs = runtime.parse("ios-xr", cmd, raw + extra)["sdrs"]
    assert sdrs["Owner"]["inventory"]["0/RSP0/CPU0"]["RP"] == {
        "node_state": "IOS XR RUN",
        "red_state": "Primary",
    }
    assert "inventory" not in sdrs["standby"]


def test_system_variable_hash(runtime: Muninn) -> None:
    """A hash at the end of a value is part of the assignment."""
    cmd = "show variables system"
    raw = _capture(cmd).replace("TMPDIR=/tmp", "TMPDIR=/tmp#")
    assert runtime.parse("ios-xr", cmd, raw)["variables"]["TMPDIR"] == ["/tmp#"]


def test_missing_memory(runtime: Muninn) -> None:
    """Keep the node and state when a reading is unavailable."""
    cmd = "show watchdog memory-state"
    raw = _capture(cmd).replace("1778.906", "N/A").replace("Normal", "Very low")
    result = runtime.parse("ios-xr", cmd, raw)
    assert "free_memory_mb" not in result and result["memory_state"] == "Very low"


def test_placement_columns(runtime: Muninn) -> None:
    """A standby state can be present without a location."""
    cmd = "show placement program all"
    raw = _capture(cmd).replace("NONE", "    ").replace("1168", "   -")
    entry = runtime.parse("ios-xr", cmd, raw)["programs"]["rcp_fs"]["placement"]
    assert "jid" not in entry and "standby" not in entry
    assert entry["standby_state"] == "NOT_SPAWNED"


def test_session_columns(runtime: Muninn) -> None:
    """Leave a blank DHCP count absent and preserve the printed total."""
    cmd = "show subscriber session all summary"
    raw = _capture(cmd).replace("8777", "    ", 1)
    result = runtime.parse("ios-xr", cmd, raw)
    assert result["by_state"]["activated"] == {"pppoe": 0, "ipsub_pkt": 0}
    assert result["state_total"]["ipsub_dhcp"] == 8777


def test_partial_statistics(runtime: Muninn) -> None:
    """Absent and unavailable VRRP counts do not imply zero."""
    cmd = "show vrrp statistics"
    raw = _capture(cmd).replace("1671706", "-")
    raw = "\n".join(line for line in raw.splitlines() if "Adverts sent" not in line)
    packets = runtime.parse("ios-xr", cmd, raw)["packets"]
    assert "total_received" not in packets and "adverts_sent" not in packets
    assert packets["bad_ttl"] == 0


def test_tcp_placeholders(runtime: Muninn) -> None:
    """Keep adjacent timing fields and timer counts for an idle connection."""
    cmd = "show tcp detail pcb all"
    raw = _capture(cmd).replace("56357", "-").replace("34 ms", "N/A ms")
    raw = raw.replace("3                0", "3                --")
    entry = runtime.parse("ios-xr", cmd, raw)["vrfs"]["0x60000000"][
        "0x00007f553800d8f8"
    ]
    assert "foreign_port" not in entry and "srtt_ms" not in entry
    assert entry["rtto_ms"] == 300
    assert entry["timers"]["AckHold"] == {"starts": 4, "wakeups": 3}


def test_wrapped_flow(runtime: Muninn) -> None:
    """Keep a wrapped flow with an unavailable current rate."""
    cmd = "show lpts pfib hardware police"
    name = "Long-Flow-Type-Continued-On-Next-Line"
    raw = _capture(cmd).replace("Fragment", name + "\n").replace("474", "--", 1)
    entry = runtime.parse("ios-xr", cmd, raw)["nodes"]["0/RP0/CPU0"]["flow_types"][
        name
    ]["0"]
    assert entry["burst"] == 1000 and "current_rate" not in entry


def test_full_name_column(runtime: Muninn) -> None:
    """An interface filling the name column still has a separate state."""
    cmd = "show im database brief location all"
    name = "GigabitEthernet0/0/0/01"
    raw = _capture(cmd).replace("FI0/2/CPU0             up", name + "up", 1)
    nodes = runtime.parse("ios-xr", cmd, raw)["nodes"]
    assert nodes["0/2/CPU0"]["interfaces"][name]["state"] == "up"


def test_blank_dampening_fields(runtime: Muninn) -> None:
    """Suppression and remaining time stay in their columns."""
    cmd = "show im dampening"
    raw = _capture(cmd).replace("629 NO", "    NO")
    entries = runtime.parse("ios-xr", cmd, raw)["interfaces"]
    assert entries["GigabitEthernet0/0/0/0"] == {"suppression": "NO"}
    cmd = "show im dampening interface TenGigE0/1/0/0"
    raw = _capture(cmd).replace("YES", "   ")
    entry = runtime.parse("ios-xr", cmd, raw)["interfaces"]["TenGigabitEthernet0/1/0/0"]
    state = entry["protocols"]["ipv6"]["ipv6"]
    assert state["remaining_seconds"] == 42 and "suppression" not in state


def test_partial_timer(runtime: Muninn) -> None:
    """An empty wakeup count leaves the next expiration in milliseconds."""
    cmd = "show tcp detail pcb all"
    raw = _capture(cmd).replace("11298/1/0", "-/1/0")
    raw = raw.replace("3                0", "                 9")
    entry = runtime.parse("ios-xr", cmd, raw)["vrfs"]["0x60000000"][
        "0x00007f553800d8f8"
    ]
    assert entry["timers"]["AckHold"] == {"starts": 4, "next_ms": 9}
    assert entry["local_app_pid"] == 11298
