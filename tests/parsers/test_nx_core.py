"""NX-OS command variants and malformed rows derived from real captures."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_ROOT = Path(__file__).parent / "nxos"


def _capture(directory: str) -> str:
    return next((_ROOT / directory).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("directory", "command"),
    [
        (
            "show_interface_counters_errors",
            "show interface ethernet 1/1 counters errors",
        ),
        ("show_vlan_counters", "show vlan id 1001 counters"),
        ("show_key_chain", "show key chain Test-KC1"),
        ("show_key_chain_mode_decrypt", "show key chain Test-KC1 mode decrypt"),
    ],
)
def test_command_forms(runtime: Muninn, directory: str, command: str) -> None:
    """The filtered and unfiltered forms share a parser."""
    output = _capture(directory)
    plain = directory.replace("_", " ")
    assert runtime.parse("nxos", command, output) == runtime.parse(
        "nxos", plain, output
    )


@pytest.mark.parametrize(
    "directory",
    [
        "show_access-lists",
        "show_access-lists_summary",
        "show_interface_counters_errors",
        "show_lacp_neighbor",
        "show_ntp_peer-status",
        "show_users",
        "show_vlan_counters",
    ],
)
def test_unrecognized_row(runtime: Muninn, directory: str) -> None:
    """A broken row after valid data must identify the offending text."""
    output = _capture(directory) + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("nxos", directory.replace("_", " "), output)


def test_repeated_line(runtime: Muninn) -> None:
    """Duplicate session identifiers cannot overwrite earlier rows."""
    output = _capture("show_users")
    output += "\n" + output.splitlines()[-1]
    with pytest.raises(ParseError, match="ttyS0"):
        runtime.parse("nxos", "show users", output)


def test_port_down(runtime: Muninn) -> None:
    """Keep a multiword down state on a partially configured port."""
    output = _capture("show_port-security_interface_ethernet_1_5")
    output = output.split("Violation Mode")[0].replace("Secure UP", "Secure DOWN")
    result = runtime.parse("nxos", "show port-security interface Eth1/5", output)
    assert result["port_status"] == "Secure DOWN"
    assert "violation_mode" not in result


def test_passive_peer(runtime: Muninn) -> None:
    """A passive mode flag is meaningful even when poll data is missing."""
    output = _capture("show_ntp_peer-status").replace("*10.4", "-10.4")
    result = runtime.parse("nxos", "show ntp peer-status", output.replace("377", "--"))
    peer = result["vrfs"]["default"]["peers"]["10.4.1.1"]
    assert peer["flag"] == "-"
    assert "reach" not in peer


@pytest.mark.parametrize(
    "command",
    [
        "show interface counters",
        "show key chain Test-KC1 detail",
        "show port-security interface Eth1/5|include",
        "show interface Eth1/5|include counters errors",
    ],
)
def test_unsupported_forms(runtime: Muninn, command: str) -> None:
    """A command without a matching capture should not resolve."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", command, _capture("show_key_chain_detail"))


@pytest.mark.parametrize(
    "directory",
    [
        "show_boot",
        "show_errdisable_recovery",
        "show_hostname",
        "show_interface_breakout",
        "show_interface_counters_errors",
        "show_interface_status_err-disabled",
        "show_lacp_counters",
        "show_lacp_neighbor",
        "show_ntp_peer-status",
        "show_ntp_peers",
        "show_switching-mode",
        "show_users",
        "show_vlan_counters",
    ],
)
def test_framing(runtime: Muninn, directory: str) -> None:
    """A command echo and trailing prompt leave the result unchanged."""
    command = directory.replace("_", " ")
    output = _capture(directory)
    body = output.strip()
    if directory == "show_errdisable_recovery":
        body = "\n".join(body.splitlines()[1:-1])
    framed = f"NX# {command}\n{body}\nNX#".replace("\n", "\r\n")
    assert runtime.parse("nxos", command, framed) == runtime.parse(
        "nxos", command, output
    )


def test_counter_columns(runtime: Muninn) -> None:
    """Wrapped ports and blank counter cells retain the column names."""
    output = _capture("show_interface_Eth1_33_counters").replace("1162614", " " * 7)
    output = output.replace("\nEth1/33 ", "\nEthernet101/23/1.1234\n        ")
    result = runtime.parse(
        "nxos", "show interface Ethernet101/23/1.1234 counters", output
    )
    counters = result["interfaces"]["Ethernet101/23/1.1234"]["input"]
    assert "octets" not in counters and counters["ucast_pkts"] == 14178
    output = _capture("show_interface_counters_errors").replace(
        "500        0", "500         "
    )
    errors = runtime.parse("nxos", "show interface counters errors", output)
    row = errors["interfaces"]["Ethernet1/13"]
    assert "fcs_err" not in row and row["out_discards"] == 14500


def test_interface_blanks(runtime: Muninn) -> None:
    """Empty descriptions, reasons, and maps must not move later values."""
    output = (
        _capture("show_interface_status_err-disabled")
        .replace("--", "  ")
        .replace("Error disabled", "")
    )
    ports = runtime.parse("nxos", "show interface status err-disabled", output)[
        "interfaces"
    ]
    assert ports["Ethernet3"] == {"status": "err-disabled"}
    output = _capture("show_interface_breakout").replace("10g-4x", "      ", 1)
    ports = runtime.parse("nxos", "show interface breakout", output)["interfaces"]
    assert ports["Ethernet1/2"] == {"breakout_ports": "Ethernet1/2/1-4"}


def test_inactive_members(runtime: Muninn) -> None:
    """Missing partner values and counters do not invalidate adjacent members."""
    output = (
        _capture("show_lacp_neighbor")
        .replace("1140        SA", "--          --")
        .replace("0x3d", "", 1)
    )
    ports = runtime.parse("nxos", "show lacp neighbor", output)["port_channels"][
        "Port-channel1"
    ]
    assert ports["Ethernet1/1"].keys().isdisjoint({"flags", "age", "port_state"})
    assert ports["Ethernet1/2"]["port_state"] == "0x3d"
    output = (
        _capture("show_lacp_counters")
        .replace("92 ", "-- ")
        .replace("0    0\n", "0\n", 1)
    )
    ports = runtime.parse("nxos", "show lacp counters", output)["port_channels"][
        "Port-channel1"
    ]
    assert ports["Ethernet1/1"].keys().isdisjoint({"lacpdus_sent", "lacpdu_errors"})
    assert ports["Ethernet1/1"]["lacpdus_received"] == 85


def test_idle_peers(runtime: Muninn) -> None:
    """Unmarked peers with missing statistics stay in the printed VRF."""
    output = (
        _capture("show_ntp_peer-status")
        .replace("*10.4", " 10.4")
        .replace("377", "   ")
        .replace("10.64.4.4", "10.4.1.1")
        .replace("0.0.0.0", "       ")
    )
    vrfs = runtime.parse("nxos", "show ntp peer-status", output)["vrfs"]
    peer = vrfs["default"]["peers"]["10.4.1.1"]
    assert (
        peer.keys().isdisjoint({"local", "flag", "reach"}) and peer["delay"] == 0.01311
    )
    assert vrfs["VRF1"]["peers"]["10.4.1.1"]["reach"] == 0
    output = _capture("show_ntp_peers").replace(" (configured)", "", 1)
    peers = runtime.parse("nxos", "show ntp peers", output)["peers"]
    assert peers["10.100.4.156"] == {"type": "Peer"}


def test_missing_resources(runtime: Muninn) -> None:
    """Preserve other CPU, memory, and process values across placeholders."""
    output = _capture("show_system_resources").split("Kernel vmalloc")[0]
    output = (
        output.replace("2.11%", "--")
        .replace("4189652K", "N/A")
        .replace("2 running", "- running")
    )
    data = runtime.parse("nxos", "show system resources", output)
    assert "kernel_vmalloc" not in data and "user_percent" not in data["cpu_states"]
    assert data["memory_usage"] == {"total_kb": 5873172, "free_kb": 1683520}
    assert data["processes"] == {"total": 901}


def test_security_placeholders(runtime: Muninn) -> None:
    """Only reported address counts, actions, and aging times appear."""
    output = (
        _capture("show_port-security")
        .replace("1025", "--")
        .replace("Shutdown", "")
        .replace(": 30", ": --")
    )
    data = runtime.parse("nxos", "show port-security", output)
    assert "total_addresses_in_system" not in data
    assert data["interfaces"]["Ethernet1/5"] == {
        "current_addresses": 11,
        "security_violation_count": 0,
    }
    output = _capture("show_port-security_interface_ethernet_1_5").replace(
        "0 mins", "-- mins"
    )
    assert "aging_time_minutes" not in runtime.parse(
        "nxos", "show port-security interface Eth1/5", output
    )


@pytest.mark.parametrize(
    ("directory", "old", "new", "path", "absent"),
    [
        (
            "show_access-lists_NTP-ACL",
            "match=0",
            "match=--",
            "access_lists IP NTP-ACL entries 10",
            "matches",
        ),
        (
            "show_access-lists_summary",
            "Configured: 1",
            "Configured: --",
            "access_lists IPV4 acl_name",
            "total_aces_configured",
        ),
        ("show_users", ".         14473", "-         --", "lines ttyS0", "idle pid"),
        (
            "show_boot",
            "kickstart variable = slot0:/n7000-s2-kickstart.8.3.0.CV.0.658.gbin",
            "kickstart variable =",
            "current supervisors sup-1",
            "kickstart",
        ),
        (
            "show_switching-mode",
            "Configured switching mode: Cut through",
            "",
            "",
            "configured_switching_mode",
        ),
        (
            "show_errdisable_recovery",
            "interval: 300",
            "interval: --",
            "",
            "timer_interval",
        ),
        (
            "show_key_chain_detail",
            "send key: 10000000",
            "send key: none",
            "key_chains Test-KC1",
            "youngest_active_send_key",
        ),
        (
            "show_key_chain",
            "text 7",
            "text --",
            "key_chains Test-KC1 keys 10000000",
            "text_type",
        ),
    ],
)
def test_missing_values(
    runtime: Muninn, directory: str, old: str, new: str, path: str, absent: str
) -> None:
    """An absent value or a placeholder does not create a default."""
    output = _capture(directory).replace(old, new, 1)
    data = runtime.parse("nxos", directory.replace("_", " "), output)
    for key in path.split():
        data = data[key]
    assert data.keys().isdisjoint(absent.split())


def test_acl_addresses(runtime: Muninn) -> None:
    """A wildcard belongs to its address, and a qualifier cannot be an address."""
    output = (
        _capture("show_access-lists")
        .replace("10 permit ip any any", "10 permit ip any 10.4.1.1 log")
        .replace("aaaa.bbff.8888 0000.0000.0000 bbbb", "any bbbb")
    )
    acls = runtime.parse("nxos", "show access-lists", output)["access_lists"]
    rule = acls["IP"]["acl_name"]["entries"]["10"]["parsed"]
    assert rule["destination"] == "10.4.1.1" and rule["log"] is True
    rule = acls["MAC"]["mac_acl"]["entries"]["10"]["parsed"]
    assert (
        "source_wildcard" not in rule
        and rule["destination_wildcard"] == "bbbb.ccff.aaaa"
    )
    with pytest.raises(ParseError, match="invalid address"):
        runtime.parse(
            "nxos", "show access-lists", output + "\n80 permit ip invalid address"
        )


def test_blank_session_columns(runtime: Muninn) -> None:
    """A comment survives blank login fields and a short placeholder PID."""
    output = _capture("show_users").replace("14473", "--").replace(" . ", "   ")
    result = runtime.parse("nxos", "show users", output.replace("*", "remote *"))
    assert result["lines"]["ttyS0"] == {
        "name": "admin",
        "time": "Sep  5 14:31",
        "comment": "remote",
        "active": True,
    }


def test_blank_status(runtime: Muninn) -> None:
    """A multiword reason stays in its column when status is empty."""
    output = _capture("show_interface_status_err-disabled").replace(
        "err-disabled", " " * 12
    )
    result = runtime.parse("nxos", "show interface status err-disabled", output)
    assert result["interfaces"]["Ethernet3"] == {"reason": "Error disabled"}


def test_recovery_columns(runtime: Muninn) -> None:
    """A multiword timer state does not become part of the reason."""
    output = _capture("show_errdisable_recovery").replace("disabled", "on hold", 1)
    result = runtime.parse("nxos", "show errdisable recovery", output)
    assert result["reasons"]["link-flap"] == "on hold"
    with pytest.raises(ParseError, match="bad  row"):
        runtime.parse(
            "nxos",
            "show errdisable recovery",
            output.replace("link-flap", "bad  row\nlink-flap"),
        )


@pytest.mark.parametrize("directory", ["show_lacp_neighbor", "show_lacp_counters"])
def test_empty_channel(runtime: Muninn, directory: str) -> None:
    """An idle channel does not hide the following active channel."""
    output = _capture(directory).replace(
        "port-channel1",
        "port-channel3 neighbors\nport-channel1"
        if directory.endswith("neighbor")
        else "port-channel3\nport-channel1",
    )
    channels = runtime.parse("nxos", directory.replace("_", " "), output)[
        "port_channels"
    ]
    assert channels["Port-channel3"] == {} and channels["Port-channel1"]
