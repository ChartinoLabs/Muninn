"""Check missing sections and columns using portions of existing captures."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.parsers.paloalto_panos.show_routing_route import ShowRoutingRouteParser
from muninn.runtime import Muninn


def _capture(directory: str, case: str = "001_basic") -> str:
    return (Path(__file__).parent / directory / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("directory", "command", "before", "absent"),
    [
        (
            "juniper_junos/show_route_summary",
            "show route summary",
            "Highwater Mark",
            {"tables", "highwater_mark"},
        ),
        (
            "juniper_junos/show_task_replication",
            "show task replication",
            "Protocol",
            {"protocols"},
        ),
        ("linux/top", "top", "PID", {"processes"}),
        (
            "nokia_sros/show_system_ntp_all",
            "show system ntp all",
            "NTP Active Associations",
            {"associations"},
        ),
        (
            "paloalto_panos/show_high_availability_all",
            "show high-availability all",
            "Local Information",
            {"local", "peer"},
        ),
        (
            "paloalto_panos/show_high_availability_path_monitoring",
            "show high-availability path-monitoring",
            "grp/name/type",
            {"paths"},
        ),
    ],
)
def test_missing_sections(
    runtime: Muninn, directory: str, command: str, before: str, absent: set[str]
) -> None:
    """Omit sections when their headings and rows are absent."""
    output, marker, _ = _capture(directory).partition(before)
    assert marker
    result = runtime.parse(directory.split("/")[0], command, output)
    assert absent.isdisjoint(result)


def test_junos_peers_and_packages(runtime: Muninn) -> None:
    """Keep summary values without adding missing peer or package lists."""
    bgp = _capture("juniper_junos/show_bgp_summary", "002_established_peers_no_tables")
    summary = runtime.parse(
        "juniper_junos", "show bgp summary", bgp.partition("Peer ")[0]
    )
    assert summary["peers"] == 4
    assert "neighbors" not in summary
    version = _capture("juniper_junos/show_version", "001_mx240")
    assert "software_packages" not in runtime.parse(
        "juniper_junos", "show version", version.partition("JUNOS Base")[0]
    )


def test_junos_cluster_tables(runtime: Muninn) -> None:
    """Omit absent interface and node tables."""
    lines = _capture("juniper_junos/show_chassis_cluster_interfaces").splitlines()
    statuses = "\n".join(line for line in lines if "link status:" in line)
    result = runtime.parse("juniper_junos", "show chassis cluster interfaces", statuses)
    assert set(result) == {"control_link_status", "fabric_link_status"}
    lines = _capture("juniper_junos/show_chassis_cluster_status").splitlines()
    groups = "\n".join(
        line for line in lines if line.startswith(("Cluster ID:", "Redundancy group:"))
    )
    result = runtime.parse("juniper_junos", "show chassis cluster status", groups)
    assert "nodes" not in result["redundancy_groups"]["0"]


def test_junos_routes(runtime: Muninn) -> None:
    """Distinguish route totals from prefix, protocol and next-hop rows."""
    output = _capture("juniper_junos/show_route")
    table = runtime.parse(
        "juniper_junos", "show route", output.partition("0.0.0.0/0")[0]
    )
    assert "prefixes" not in table["inet.0"]
    table = runtime.parse("juniper_junos", "show route", output.partition(">")[0])
    assert "next_hops" not in table["inet.0"]["prefixes"]["0.0.0.0/0"]["routes"][0]
    summary = _capture("juniper_junos/show_route_summary").partition("Direct:")[0]
    result = runtime.parse("juniper_junos", "show route summary", summary)
    assert "protocols" not in result["tables"]["inet.0"]


@pytest.mark.parametrize(
    ("directory", "case", "command", "row", "name", "field"),
    [
        (
            "juniper_junos/show_vlans",
            "001_basic",
            "show vlans",
            "default-switch",
            "v100-Control",
            "interfaces",
        ),
        (
            "nokia_sros/show_router_interface",
            "001_mixed_interfaces",
            "show router interface",
            "L3-Telecom-IXR01-1",
            "L3-Telecom-IXR01-1",
            "ip_addresses",
        ),
    ],
)
def test_missing_member_column(
    runtime: Muninn,
    directory: str,
    case: str,
    command: str,
    row: str,
    name: str,
    field: str,
) -> None:
    """Retain an empty column only when the table names it."""
    lines = _capture(directory, case).splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith(row))
    for start in (0, index):
        output = "\n".join(lines[start : index + 1])
        result = runtime.parse(directory.split("/")[0], command, output)
        entry = result.get("vlans", result)[name]
        if start == 0:
            assert entry[field] == {}
        else:
            assert field not in entry


def test_memory_sections(runtime: Muninn) -> None:
    """Report only the memory sections present in the capture."""
    output = _capture("linux/dmidecode_-t_memory", "002_qemu_vm")
    arrays, marker, devices = output.partition("Handle 0x1100")
    assert set(runtime.parse("linux", "dmidecode -t memory", arrays)) == {
        "physical_memory_arrays"
    }
    assert set(runtime.parse("linux", "dmidecode -t memory", marker + devices)) == {
        "memory_devices"
    }


def test_missing_fixed_columns(runtime: Muninn) -> None:
    """Omit unprinted trailing columns."""
    lines = _capture("linux/nmcli_connection_show").splitlines()
    header, row = lines[:2]
    result = runtime.parse(
        "linux", "nmcli connection show", header + "\n" + row[: header.index("TYPE")]
    )
    assert set(result["Wired connection 1"]) == {"uuid"}
    output = _capture(
        "paloalto_panos/show_routing_route", "001_vr_handoff_mixed_routes"
    )
    lines = output.splitlines()
    header, row = lines[6:8]
    result = runtime.parse(
        "paloalto_panos",
        "show routing route",
        "\n".join([*lines[:7], row[: header.index("nexthop")]]),
    )
    assert result["VR_HANDOFF"]["0.0.0.0/0"] == [
        {"destination": "0.0.0.0/0", "virtual_router": "VR_HANDOFF"}
    ]


def test_route_before_virtual_router_heading() -> None:
    """Reject routes without a virtual router even if a later table has one."""
    output = _capture(
        "paloalto_panos/show_routing_route", "002_host_and_internal_routes"
    )
    output = output.replace("VIRTUAL ROUTER: default (id 1)\n", "", 1)
    with pytest.raises(
        ParseError, match="Route row before virtual router heading"
    ) as exc:
        ShowRoutingRouteParser.parse(output)
    assert isinstance(exc.value.__cause__, ValueError)


def test_same_prefix_in_two_virtual_routers(runtime: Muninn) -> None:
    """Keep the same destination separate across virtual routers."""
    output = _capture("paloalto_panos/show_routing_route", "003_bgp_and_ospf_routes")
    second = output.replace("default (id 1)", "blackhole (id 2)")
    result = runtime.parse(
        "paloalto_panos", "show routing route", output + "\n" + second
    )
    for router in ("default", "blackhole"):
        routes = result[router]["10.9.1.0/24"]
        assert [route["virtual_router"] for route in routes] == [router, router]
        assert [route["flags"] for route in routes] == ["?B", "A Oi"]


def test_management_name(runtime: Muninn) -> None:
    """Read the management interface name only from its label."""
    output = _capture("paloalto_panos/show_interface_management").partition(
        "Name: Management Interface"
    )[2]
    assert "name" not in runtime.parse(
        "paloalto_panos", "show interface management", output
    )
