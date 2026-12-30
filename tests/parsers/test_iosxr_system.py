"""Robustness checks using in-memory variants of IOS-XR captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError
from muninn.exceptions import EmptyOutputError

_ROOT = Path(__file__).parent / "cisco_iosxr"


def _capture(command: str, case: str = "001") -> str:
    return next(
        (_ROOT / command.replace(" ", "_")).glob(f"{case}_*/input.txt")
    ).read_text()


def test_bgp_ipv6(runtime: Muninn) -> None:
    """Preserve AS notation, IPv6 prefixes, wrapped neighbors and state text."""
    cmd = "show protocols bgp"
    text = (
        _capture(cmd)
        .replace("BGP 40", "BGP 1.10")
        .replace("IPv4", "IPv6")
        .replace("10.100.0.0/16", "2001:db8::/48")
        .replace(
            "10.5.0.2          Idle",
            "2001:db8:1234:5678::1\n                      Idle (Admin)",
        )
        .replace("10.9.0.3", "fe80::1%Gi0/0/0/0")
    )
    family = runtime.parse("ios-xr", cmd, text)["bgp"]["1.10"]["address_families"][
        "IPv6 Unicast"
    ]
    assert family["sourced_networks"][0] == "2001:db8::/48 backdoor"
    assert family["routing_information_sources"] == {
        "2001:db8:1234:5678::1": "Idle (Admin)",
        "fe80::1%Gi0/0/0/0": "Idle",
    }


def test_protocol_boundaries(runtime: Muninn) -> None:
    """Unknown protocols cannot modify the last area, even with matching labels."""
    cmd = "show protocols ospf"
    text = (
        _capture(cmd)
        + '\nRouting Protocol "OTHER"\n    Loopback99\n    MPLS/TE disabled\n'
    )
    assert runtime.parse("ios-xr", cmd, text) == runtime.parse(
        "ios-xr", cmd, _capture(cmd)
    )


def test_ospf_instances(runtime: Muninn) -> None:
    """Distinguish VRFs and redistribution instances, merging repeated area sections."""
    cmd = "show protocols ospf"
    text = _capture(cmd).replace("isis 10", "isis blue with metric 12\n    isis 10")
    text += "\n  Area 0\n    Lo2\n"
    second = text.replace("OSPF 1", "OSPF 1 VRF test").replace("Lo2", "Lo3")
    result = runtime.parse("ios-xr", cmd, text + second)
    instance = result["ospf"]["1"]
    assert instance["redistribution"]["isis"]["processes"] == {
        "blue": {"metric": 12},
        "10": {"metric": 3333},
    }
    assert instance["areas"]["0"]["interfaces"][-1] == "Loopback2"
    assert (
        result["vrfs"]["test"]["ospf"]["1"]["areas"]["0"]["interfaces"][-1]
        == "Loopback3"
    )


def test_wrapped_fixes(runtime: Muninn) -> None:
    """A printed count and the captured packages are independent."""
    cmd = "show install commit summary"
    text = (
        _capture(cmd)
        .replace("count: 6", "count: 50")
        .replace(", xr-8000-leabaofa", ",\n              xr-8000-leabaofa")
    )
    text += "\n  CSCwi62344: xr-extra\n"
    result = runtime.parse("ios-xr", cmd, text)
    assert result["fix_count"] == 50
    assert result["committed_fixes"]["CSCwi62344"] == [
        "xr-8000-core",
        "xr-8000-cpa-npu",
        "xr-8000-leabaofa",
        "xr-networkboot",
        "xr-extra",
    ]


def test_inactive(runtime: Muninn) -> None:
    """Keep packages in repeated SDR sections and report counts verbatim."""
    cmd = "show install inactive summary"
    text = _capture(cmd)
    result = runtime.parse("ios-xr", cmd, text + text.replace("diags", "services"))
    assert result["sdrs"]["Owner"]["inactive_packages"] == [
        "disk0:asr9k-diags-3.7.2",
        "disk0:asr9k-services-3.7.2",
    ]
    flat = _capture("show install inactive", "002").splitlines()
    assert runtime.parse("ios-xr", cmd, "\n".join(flat[:4]))["package_count"] == 14


def test_inventory_boundary(runtime: Muninn) -> None:
    """An entry without a PID row must not consume the next NAME."""
    cmd = "show inventory raw"
    lines = _capture(cmd).splitlines()
    del lines[1]
    items = runtime.parse("ios-xr", cmd, "\n".join(lines))
    assert len(items) == 26
    assert items["Rack 0-Control Card Slot 0"]["description"].endswith("Slot 0")


def test_snmp_ports(runtime: Muninn) -> None:
    """Two ports at the same IPv6 address have independent counters."""
    cmd = "show snmp"
    text = (
        _capture(cmd)
        .replace("10.0.0.1, udp-port: 162", "2001:ab8::1, udp-port: 10162")
        .replace("pkts sent: 0", "pkts sent: 9", 1)
    )
    text += "\nLogging to Other host: 192.0.2.1\nNumber of pkts sent: 77\n"
    ports = runtime.parse("ios-xr", cmd, text)["hosts"]["2001:ab8::1"]
    assert ports["10162"]["Trap"]["packets_sent"] == 9
    assert ports["162"]["Trap"]["packets_sent"] == 0


def test_snmp_users(runtime: Muninn) -> None:
    """Separate notification types and users on the same endpoint."""
    cmd = "show snmp host"
    text = (
        _capture(cmd)
        .replace("10.0.0.3", "10.0.0.1")
        .replace("10.0.0.4", "10.0.0.1")
        .replace("public2      security", "public2\n    security")
    )
    port = runtime.parse("ios-xr", cmd, text)["hosts"]["10.0.0.1"]["162"]
    assert port["trap"]["users"] == {
        "priv_comm": {"security_model": "v3 auth"},
        "public": {"security_model": "v2c"},
    }
    assert port["inform"]["users"]["public2"]["security_model"] == "v2c"


def test_tacacs_vrf(runtime: Muninn) -> None:
    """IPv6 servers can recur in a different VRF without a scope marker."""
    cmd = "show tacacs"
    text = (
        _capture(cmd).replace("127.0.0.1/24", "2001:db8::1/49").replace("IPv4", "IPv6")
    )
    vrfs = runtime.parse(
        "ios-xr",
        cmd,
        text
        + text.replace("default [private]", "blue").replace(
            "up single", "not ready single"
        ),
    )["vrfs"]
    assert vrfs["blue"]["2001:db8::1/49"]["status"] == "not ready"
    assert vrfs["default"]["2001:db8::1/49"]["scope"] == "private"


def test_processes(runtime: Muninn) -> None:
    """Keep repeated registered items and wrapped startup arguments."""
    cmd = "show processes isis"
    text = _capture(cmd).replace(
        "Process name: isis", "Process name: isis\n  Args: --one\n        --two"
    )
    text = text.replace(
        "Registered item(s):",
        "Registered item(s): first\n              Registered item(s):",
    )
    jobs = runtime.parse("ios-xr", cmd, text)["jobs"]
    assert jobs["1011"]["args"] == "--one --two"
    assert jobs["1012"]["registered_items"] == [
        "first",
        "cfg/gl/isis/instance/.*/ord_A/",
    ]


def test_blocked_names(runtime: Muninn) -> None:
    """A process or blocker name can include spaces."""
    cmd = "show processes blocked"
    text = (
        _capture(cmd)
        .replace("pm_collector", "PM Collector")
        .replace("sysdb_mc", "sysdb worker")
    )
    thread = runtime.parse("ios-xr", cmd, text)["jobs"]["122"]["47914"]
    assert thread["process_name"] == "PM Collector"
    assert thread["blocked_on_process"] == "sysdb worker"


def test_memory_names(runtime: Muninn) -> None:
    """Process names follow all of the variable-unit memory columns."""
    cmd = "show processes memory detail"
    text = _capture(cmd).replace("bgp_epe", "BGP worker")
    job = runtime.parse("ios-xr", cmd, text)["jobs"]["1257"]
    assert job["process"] == "BGP worker"
    assert job["dynamic_limit"] == "unlimited"


def test_terminal(runtime: Muninn) -> None:
    """Keep wrapped and repeated transport lists."""
    cmd = "show terminal"
    text = _capture(cmd).replace(
        "none.", "ssh,\n    telnet.\nAllowed transports are local."
    )
    assert runtime.parse("ios-xr", cmd, text)["allowed_transports"] == [
        "ssh",
        "telnet",
        "local",
    ]


def test_line(runtime: Muninn) -> None:
    """An automatic speed and named ACLs are printable values."""
    cmd = "show line"
    text = _capture(cmd).replace("115200", "auto", 1).replace("-/-", "IN/OUT", 1)
    entry = runtime.parse("ios-xr", cmd, text)["lines"]["con0/RP0/CPU0"]
    assert (entry["speed"], entry["access_in"], entry["access_out"]) == (
        "auto",
        "IN",
        "OUT",
    )


def test_ssh_history(runtime: Muninn) -> None:
    """An outbound session can reuse the inbound session and channel IDs."""
    cmd = "show ssh history"
    text = _capture(cmd)
    text += "\nOutgoing sessions\n" + text.splitlines()[-1].replace(
        "172.16.1.254", "2001:db8::a"
    )
    result = runtime.parse("ios-xr", cmd, text)
    assert result["incoming"]["2"]["1"]["host"] == "172.16.1.254"
    assert result["outgoing"]["2"]["1"]["host"] == "2001:db8::a"


def test_ssh_details(runtime: Muninn) -> None:
    """An unfamiliar direction cannot attach its rows to outgoing sessions."""
    cmd = "show ssh session details"
    text = _capture(cmd)
    extra = "\nOther Session\n" + text.splitlines()[-1]
    assert runtime.parse("ios-xr", cmd, text + extra) == runtime.parse(
        "ios-xr", cmd, text
    )


def test_prefix_set(runtime: Muninn) -> None:
    """Collect wrapped IPv6 length qualifiers without normalizing the prefix."""
    cmd = "show rpl prefix-set"
    text = _capture(cmd).replace("ge 65 le 98", "ge 65\n       le 98")
    assert (
        runtime.parse("ios-xr", cmd, text)["prefix_sets"]["test6"][-1]
        == "2001:db8:4::/64 ge 65 le 98"
    )


def test_boot(runtime: Muninn) -> None:
    """Wrapped kernel arguments retain duplicate options and standalone flags."""
    cmd = "show variables boot"
    text = _capture(cmd)
    wrapped = text.replace(" quiet ", "\n  quiet ").replace(
        " console=hvc0", "\nconsole=hvc0"
    )
    assert runtime.parse("ios-xr", cmd, wrapped) == runtime.parse("ios-xr", cmd, text)


def test_leases(runtime: Muninn) -> None:
    """The same client can lease two addresses in a VRF."""
    cmd = "show dhcp ipv4 server binding"
    text = _capture(cmd)
    text += "\n" + text.splitlines()[-1].replace("172.16.1.2", "172.16.2.2").replace(
        "82910", "Infinite"
    )
    leases = runtime.parse("ios-xr", cmd, text)["vrfs"]["DHCP-SERVER-LOCAL"][
        "58ac.7881.ab02"
    ]
    assert leases["172.16.1.2"]["lease_remaining"] == 82910
    assert leases["172.16.2.2"]["lease_remaining"] == "Infinite"
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", cmd, text + "\n" + text.splitlines()[-1])


def test_no_leases(runtime: Muninn) -> None:
    """Only a table without rows is empty; an unknown row is an error."""
    cmd = "show dhcp ipv4 server binding"
    text = "\n".join(_capture(cmd).splitlines()[1:-1])
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", cmd, text)
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", cmd, text + "\nunknown row")


def test_ptp(runtime: Muninn) -> None:
    """A long IPv6 master address and its state flags may wrap."""
    cmd = "show ptp foreign-masters brief"
    text = (
        _capture(cmd)
        .replace(
            "Ethernet  8478.ac6c.0a91",
            "IPv6      2001:db8:1234:5678::a\n                 ",
        )
        .replace("M,Q,GM", "M,Q,\n               GM")
    )
    clock = runtime.parse("ios-xr", cmd, text)["interfaces"][
        "TenGigabitEthernet0/0/2/1"
    ]["2001:db8:1234:5678::a"]
    assert clock["state"] == ["M", "Q", "GM"]


def test_hsrp(runtime: Muninn) -> None:
    """Free-form ISSU status survives unfamiliar labels."""
    cmd = "show hsrp status"
    text = _capture(cmd).replace(
        "not in progress", "waiting for standby\n  New detail: ok"
    )
    assert runtime.parse("ios-xr", cmd, text)["issu_status"] == "waiting for standby"


def test_sync(runtime: Muninn) -> None:
    """Keep selection points and separate named sources from prior interfaces."""
    cmd = "show frequency synchronization interfaces"
    text = _capture(cmd).replace("SPA_RX_2", "SPA_RX_2,\n    SPA_RX_3")
    text += (
        "\nInterface SyncClock (standby)\n  Input:\n    Up\n"
        "  Extra:\n    Effective QL: Test\n"
    )
    interfaces = runtime.parse("ios-xr", cmd, text)["interfaces"]
    assert interfaces["SyncClock"]["input"] == {"state": "Up"}
    assert interfaces["TenGigabitEthernet0/0/2/0"]["next_selection_points"] == [
        "SPA_RX_2",
        "SPA_RX_3",
    ]


@pytest.mark.parametrize(
    "cmd", ["show processes", "show processes blocked", "show processes memory detail"]
)
def test_job_locations(runtime: Muninn, cmd: str) -> None:
    """Local job IDs may recur on another node."""
    text = _capture(cmd)
    expected = runtime.parse("ios-xr", cmd, text)["jobs"]
    combined = f"Node: 0/RP0/CPU0\n{text}\nLocation: 0/RP1/CPU0\n{text}"
    assert runtime.parse("ios-xr", cmd, combined)["locations"] == {
        "0/RP0/CPU0": {"jobs": expected},
        "0/RP1/CPU0": {"jobs": expected},
    }


def test_snmp_scopes(runtime: Muninn) -> None:
    """An endpoint can have its own statistics in another VRF."""
    cmd = "show snmp"
    text = _capture(cmd).replace(
        "10.0.0.2, udp-port: 162", "10.0.0.1,\n      udp-port: 162-blue"
    )
    result = runtime.parse("ios-xr", cmd, text)
    assert (
        result["vrfs"]["blue"]["10.0.0.1"]["162"]["Inform"]["queue_max_length"] == 100
    )
    assert "Inform" not in result["hosts"]["10.0.0.1"]["162"]


def test_tacacs_extra_fields(runtime: Muninn) -> None:
    """Extra server statistics and unfamiliar connection modes are harmless."""
    cmd = "show tacacs"
    text = (
        _capture(cmd)
        .replace("errors=0", "errors=0 timeouts=3")
        .replace("false family", "negotiating family")
    )
    stats = runtime.parse("ios-xr", cmd, text)["vrfs"]["default"]["127.0.0.1/24"]
    assert stats["errors"] == 0
    assert stats["single_connect"] == "negotiating"


def test_wrapped_ssh_history(runtime: Muninn) -> None:
    """Version and authentication may wrap after a long IPv6 host."""
    cmd = "show ssh history"
    text = _capture(cmd).replace("172.16.1.254", "2001:db8:1234::5678\n            ")
    row = runtime.parse("ios-xr", cmd, text)["incoming"]["1"]["1"]
    assert row["host"] == "2001:db8:1234::5678"
    assert row["version"] == "v2"


def test_blocked_durations(runtime: Muninn) -> None:
    """Alternate elapsed time spellings must retain the printed unit."""
    cmd = "show processes blocked"
    text = _capture(cmd).replace("0000:00:00.0005", "5ms")
    assert (
        runtime.parse("ios-xr", cmd, text)["jobs"]["122"]["47914"]["time_in_state"]
        == "5ms"
    )


def test_other_sync_input(runtime: Muninn) -> None:
    """An unfamiliar input detail does not invalidate other synchronization data."""
    cmd = "show frequency synchronization interfaces"
    text = _capture(cmd).replace("    Down\n", "    Reference: standby\n")
    assert (
        runtime.parse("ios-xr", cmd, text)["interfaces"]["TenGigabitEthernet0/0/2/0"][
            "input"
        ]["priority"]
        == 5
    )


def test_unidentified_sdr(runtime: Muninn) -> None:
    """A new SDR heading ends the prior package list even if its name is absent."""
    cmd = "show install inactive summary"
    text = _capture(cmd)
    extra = text.replace("    Owner", "").replace("diags", "other")
    assert runtime.parse("ios-xr", cmd, text + extra) == runtime.parse(
        "ios-xr", cmd, text
    )


def test_unfamiliar_sync_section(runtime: Muninn) -> None:
    """Skip unsupported section contents without discarding an interface."""
    cmd = "show frequency synchronization interfaces"
    text = (
        _capture(cmd) + "\nInterface Gi0/1/0/1 (up)\n  Input:\n    Method: alternate\n"
    )
    result = runtime.parse("ios-xr", cmd, text)
    assert result["interfaces"]["GigabitEthernet0/1/0/1"] == {"state": "up"}


def test_other_package_table(runtime: Muninn) -> None:
    """A new kind of package table ends the preceding known one."""
    cmd = "show install commit summary"
    text = _capture(cmd)
    changed = text.replace(
        "Committed Fixes (",
        "Other Packages    Version\nxr-test    2.1\nCommitted Fixes (",
    )
    assert runtime.parse("ios-xr", cmd, changed) == runtime.parse("ios-xr", cmd, text)


def test_bgp_family_continuation(runtime: Muninn) -> None:
    """A repeated address family can continue its source table."""
    cmd = "show protocols bgp"
    text = _capture(cmd)
    extra = (
        "\nAddress Family IPv4 Unicast:\n  Routing Information Sources:\n"
        "    10.0.0.7    Active\n"
    )
    result = runtime.parse("ios-xr", cmd, text + extra)
    family = result["bgp"]["40"]["address_families"]["IPv4 Unicast"]
    assert len(family["routing_information_sources"]) == 3
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", cmd, text + extra + extra)


def test_process_prefix(runtime: Muninn) -> None:
    """A later node heading must leave earlier unqualified jobs intact."""
    cmd = "show processes"
    text = _capture(cmd)
    combined = text + "\nNode: 0/RP0/CPU0\n" + text
    result = runtime.parse("ios-xr", cmd, combined)
    assert result["jobs"] == result["locations"]["0/RP0/CPU0"]["jobs"]


def test_fractional_stop_bits(runtime: Muninn) -> None:
    """Serial stop bits can be fractional."""
    cmd = "show terminal"
    text = _capture(cmd).replace("2 stopbits", "1.5 stopbits")
    assert runtime.parse("ios-xr", cmd, text)["stop_bits"] == 1.5
