"""Regression tests for additional CLI layouts."""

from pathlib import Path
from textwrap import dedent

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError


def _capture(path: str) -> str:
    return (Path(__file__).parent / path / "input.txt").read_text()


@pytest.mark.parametrize(
    ("path", "before"),
    [
        ("arista_eos/dir/002_recursive", "4093313024 bytes"),
        ("arista_eos/show_inventory/002_epoch", "  /mnt/flash"),
        (
            "juniper_junos/show_ddos-protection_statistics/002_no_flow_modes",
            "    Logging",
        ),
        ("juniper_junos/show_system_processes_brief/002_evolved", "MiB Mem"),
        ("linux/ifconfig/003_link_encap", "          RX packets"),
        ("nxos/show_access-lists/003_qualifiers", "        30 permit"),
        ("nxos/show_interface_brief/002_management_down", "mgmt0"),
        ("nxos/show_ip_igmp_snooping/003_source_proxy", "  Lookup mode"),
        ("nxos/show_license_usage/002_authorization", "  Count"),
        ("paloalto_panos/show_jobs_all/002_dequeued", "2017/02/28"),
        ("viptela/show_control_connections/005_edge_proxy", "        vsmart"),
    ],
)
def test_unreadable_row(path: str, before: str) -> None:
    """Require an error identifying the unexpected row among valid rows."""
    os, command, _ = path.split("/")
    text = _capture(path).replace(before, "unexpected row\n" + before, 1)
    with pytest.raises(ParseError, match="unexpected row"):
        Muninn().parse(os, command.replace("_", " "), text)


def test_edge_connections() -> None:
    """Allow new states and reject invalid proxy values and duplicate keys."""
    text = _capture("viptela/show_control_connections/005_edge_proxy")
    runtime = Muninn()
    command = "show control connections"
    result = runtime.parse("viptela", command, text.replace("up ", "down ", 1))
    assert (
        runtime.parse("viptela", command, dedent(text).replace("up ", "down ", 1))
        == result
    )
    assert result["peers"]["vsmart"]["172.16.255.20"]["mpls"]["state"] == "down"
    with pytest.raises(ParseError, match="proxy"):
        runtime.parse("viptela", command, text.replace("Yes", "maybe", 1))
    with pytest.raises(ParseError, match="Duplicate SD-WAN entry"):
        runtime.parse("viptela", command, text.replace("lte ", "mpls ", 1))


def test_repeated_directory() -> None:
    """A repeated path must not erase the previous section."""
    text = _capture("arista_eos/dir/002_recursive")
    with pytest.raises(ParseError, match="Repeated directory"):
        Muninn().parse("eos", "dir", text.replace("flash:/debug/proc", "flash:/debug"))


def test_license_blocks() -> None:
    """Keep package status separate from authorization and omit absent counts."""
    text = _capture("nxos/show_license_usage/002_authorization")
    other = text[text.index("(LAN_") :].replace("LAN_", "WAN_", 1)
    other = other.replace("IN USE", "PENDING").replace("Count: 1", "Count: --")
    text = text.replace("IN USE", "--")
    result = Muninn().parse("nxos", "show license usage", text + "\n" + other)
    assert "status" not in result["licenses"]["LAN_ENTERPRISE_SERVICES_PKG"]
    assert result["license_authorization_status"] == "Not Applicable"
    package = result["licenses"]["WAN_ENTERPRISE_SERVICES_PKG"]
    assert package["status"] == "PENDING"
    assert "license_count" not in package


def test_acl_qualifiers() -> None:
    """Distinguish ICMP types from shared qualifiers and reject unknown TCP flags."""
    text = _capture("nxos/show_access-lists/003_qualifiers")
    runtime = Muninn()
    result = runtime.parse(
        "nxos",
        "show access-lists",
        text.replace("ttl-exceeded", "log").replace("ack psh", "syn urg"),
    )
    tcp = result["access_lists"]["IP"]["acl-test"]["entries"]["30"]
    assert tcp["parsed"]["tcp_flags"] == ["syn", "urg", "rst", "fin"]
    acl = result["access_lists"]["IP"]["copp-system-p-acl-traceroute"]
    assert acl["entries"]["10"]["parsed"]["log"] is True
    with pytest.raises(ParseError, match="bad-flag"):
        runtime.parse(
            "nxos", "show access-lists", text.replace("rst fin", "rst bad-flag")
        )


@pytest.mark.parametrize(
    "path",
    [
        "arista_eos/dir/001_basic",
        "arista_eos/show_inventory/001_basic",
        "juniper_junos/show_ddos-protection_statistics/001_basic",
        "paloalto_panos/show_jobs_all/001_basic",
        "viptela/show_control_connections/002_lab_controller",
    ],
)
def test_released_layouts(runtime: Muninn, path: str) -> None:
    """Keep accepting extra lines and repeated records on released layouts."""
    os, name, _ = path.split("/")
    command = name.replace("_", " ")
    text = _capture(path)
    edited = text.rstrip() + "\n" + text.splitlines()[-1] + "\nextra line"
    assert runtime.parse(os, command, edited) == runtime.parse(os, command, text)


def test_recursive_names(runtime: Muninn) -> None:
    """Keep spaces in recursive paths and omit an unavailable file size."""
    text = _capture("arista_eos/dir/002_recursive").replace("Fossil", "Fossil Backup")
    data = runtime.parse("eos", "dir", text.replace("1465", "--", 1))
    assert data["subdirectories"]["flash:/Fossil Backup"] == {}
    assert "size" not in data["files"][".CloudInitLogs"]


def test_inventory_columns(runtime: Muninn) -> None:
    """Do not shift epoch, serial or revision across missing inventory cells."""
    text = _capture("arista_eos/show_inventory/002_epoch")
    text = text.replace("2021-09-02", " " * 10).replace("XM     02", "XM")
    text = text.replace("TLN8862170HW", " " * 12).replace("Not Present", "Faulted")
    data = runtime.parse("eos", "show inventory", text.replace("0.0 8", "0.0 -"))
    assert (
        "manufacturing_date" not in data["system"]
        and data["system"]["epoch"] == "01.00"
    )
    ports = data["transceivers"]
    assert (
        ports["1"]["serial_number"] == "MZM2081503XM" and "revision" not in ports["1"]
    )
    assert ports["5"]["revision"] == "20" and "serial_number" not in ports["5"]
    assert ports["36"] == {"status": "Faulted"}
    assert "size_gb" not in data["storage_devices"]["/mnt/flash"]


def test_short_statistics(runtime: Muninn) -> None:
    """Omit unavailable fields and reject unknown boolean spellings."""
    text = _capture("juniper_junos/show_ddos-protection_statistics/002_no_flow_modes")
    cmd = "show ddos-protection statistics"
    edited = text.replace("Yes", "-", 1).replace(" 19", " --")
    data = runtime.parse("junos", cmd, edited + "\nr1>")
    assert (
        "policing_on_routing_engine" not in data
        and "total_violation_counts" not in data
    )
    with pytest.raises(ParseError, match="Policing"):
        runtime.parse("junos", cmd, text.replace("Yes", "maybe", 1))


def test_node_summary(runtime: Muninn) -> None:
    """Allow a trailing prompt but reject extra text on a summary row."""
    text = _capture("juniper_junos/show_system_processes_brief/002_evolved")
    cmd = "show system processes brief"
    assert len(runtime.parse("junos", cmd, text + "\nr1>")["nodes"]) == 3
    with pytest.raises(ParseError, match="junk"):
        runtime.parse("junos", cmd, text.replace("zombie", "zombie junk", 1))


def test_ifconfig_layouts(runtime: Muninn) -> None:
    """Allow a wrapped name, shell prompts and empty counters on legacy output."""
    text = _capture("linux/ifconfig/003_link_encap").replace(
        "eth0      Link", "eth0.123456789\n          Link"
    )
    text = (
        text.replace("errors:0", "errors:--")
        .replace("Metric:1", "Metric:-")
        .replace("txqueuelen:1000", "txqueuelen:--")
    )
    data = runtime.parse(
        "linux", "ifconfig", f"user@host$ ifconfig\n{text}\nuser@host$"
    )
    entry = data["eth0.123456789"]
    assert "metric" not in entry and "tx_queue_length" not in entry
    assert "rx_errors" not in entry["counters"]
    modern = _capture("linux/ifconfig/001_basic")
    addr = modern.splitlines()[1]
    assert runtime.parse(
        "linux", "ifconfig", modern.replace(addr, addr + "\n" + addr)
    ) == runtime.parse("linux", "ifconfig", modern)


def test_management_table(runtime: Muninn) -> None:
    """Keep the old mixed table result and align sparse standalone rows."""
    cmd = "show interface brief"
    text = _capture("nxos/show_interface_brief/001_basic")
    mixed = runtime.parse("nxos", cmd, text.replace("1000     1500", "--       1500"))
    assert "mgmt0" not in mixed and "Ethernet1/1" in mixed
    assert runtime.parse_with_nulls("nxos", cmd, text)["Loopback1"] == {
        "status": "up",
        "description": None,
    }
    text = _capture("nxos/show_interface_brief/002_management_down")
    for gap in ("", "\n                    "):
        row = text.replace("--           down", f"very-long-vrf{gap}down")
        result = runtime.parse("nxos", cmd, row.replace("1500", "") + "\nswitch#")
        assert result["mgmt0"] == {
            "vrf": "very-long-vrf",
            "status": "down",
            "ip_address": "10.2.14.39",
        }


def test_pending_job(runtime: Muninn) -> None:
    """Position can precede dequeue, and completion can follow a blank result."""
    text = _capture("paloalto_panos/show_jobs_all/002_dequeued")
    text = text.replace(
        " 10:19:48            7 ", "                     7           2 "
    )
    text = text.replace("FIN     OK 10:20:11", "PEND").replace(
        "OK 10:14:21", "   10:14:21"
    )
    jobs = runtime.parse("paloalto_panos", "show jobs all", text)
    assert jobs["7"] == {
        "enqueued": "2017/02/28 10:19:48",
        "position_in_q": 2,
        "job_type": "FqdnRefresh",
        "status": "PEND",
    }
    assert jobs["6"]["completed"] == "10:14:21" and "result" not in jobs["6"]


def test_sparse_edge_columns(runtime: Muninn) -> None:
    """Keep organization names and peer state with missing fields and blank lines."""
    text = _capture("viptela/show_control_connections/003_edge_organization")
    text = text.replace("Cisco    ", "Cisco Lab").replace("No    up", "      up", 1)
    text = text.replace("14:12:19:13 0", "14:12:19:13").replace("12646", "--   ", 2)
    text = text.replace("        vsmart", "\n        vsmart", 1)
    result = runtime.parse("viptela", "show control connections", text + "\nvEdge#")
    peer = result["peers"]["vsmart"]["1.1.1.3"]["blue"]
    assert peer["organization"] == "Cisco Lab" and peer["state"] == "up"
    assert (
        not {"proxy", "controller_group_id", "private_port", "public_port"}
        & peer.keys()
    )
