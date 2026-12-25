"""NX-OS OSPF and RIP cases derived from captured rows."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).with_name("nxos") / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show ip ospf",
        "show ip ospf neighbors detail",
        "show ip ospf virtual-links",
        "show ip ospf sham-links",
        "show ip ospf mpls ldp interface",
        "show ip ospf database router detail",
        "show ip ospf database network detail",
        "show ip ospf database external detail",
        "show ip rip",
        "show ip rip interface",
        "show ip rip route",
        "show ipv6 ospfv3 neighbors detail",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """Report unrecognized rows under the final heading."""
    raw = _capture(command)
    wrapped = f"sw-01# {command}\n{raw}\nsw-01#".replace("\n", "\r\n")
    assert runtime.parse("nxos", command, wrapped) == runtime.parse(
        "nxos", command, raw
    )
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("nxos", command + " vrf all", _capture(command) + "\ndamaged row")


def test_down_neighbor(runtime: Muninn) -> None:
    """Accept a down adjacency with no options, priority, or dead timer."""
    raw = _capture("show ip ospf neighbors detail").split("Neighbor priority")[0]
    raw = raw.replace("FULL", "DOWN").replace("08:38:40", "-")
    command = "show ip ospf neighbors 10.36.3.3 detail vrf default"
    result = runtime.parse("nxos", command, raw)
    peers = result["vrfs"]["default"]["processes"]["1"]["neighbors"]
    assert peers["Ethernet2/2"]["10.36.3.3"] == {
        "state": "DOWN",
        "state_changes": 5,
        "address": "10.2.3.3",
        "area": "0.0.0.0",
    }


@pytest.mark.parametrize("suffix", ["", " vrf blue", " vrf all"])
def test_ospf_neighbor_aliases(runtime: Muninn, suffix: str) -> None:
    """Both spellings preserve parallel links and tolerate extra lines."""
    raw = _capture("show ip ospf neighbors").replace("FULL", "full") + "\nextra line"
    result = runtime.parse("nxos", "show ip ospf neighbor", raw)
    assert runtime.parse("nxos", "show ip ospf neighbors" + suffix, raw) == result
    process = result["vrfs"]["blue"]["processes"]["100"]
    assert process["total_neighbors"] == 5
    assert len(process["neighbors"]) == 5
    assert process["neighbors"]["Ethernet1/49"]["3.3.3.3"]["state"] == "FULL"
    assert process["neighbors"]["Port-channel9.9"]["3.3.3.3"]["address"] == "44.1.1.2"


def test_parallel_rip_paths(runtime: Muninn) -> None:
    """Keep a repeated next hop on different interfaces and reject a duplicate."""
    command = "show ip rip route"
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if "metric 3" in line)
    extra = row.replace("1/1.100", "1/2.100").replace("00:00:05", "never")
    no_interface = row.replace(" Ethernet1/1.100", "")
    raw = raw.replace("next-hops 1", "next-hops -", 1)
    edited = raw.replace(row, f"{row}\n{extra}\n{no_interface}", 1)
    result = runtime.parse("nxos", command, edited)
    routes = result["vrfs"]["default"]["processes"]["rip-1"]["routes"]
    route = routes["10.1.3.0/24"]
    assert "next_hop_count" not in route
    paths = route["next_hops"]["10.1.2.2"]
    assert [(p.get("interface"), p["timeout"]) for p in paths] == [
        ("Ethernet1/1.100", "00:00:05"),
        ("Ethernet1/2.100", "never"),
        (None, "00:00:05"),
    ]
    with pytest.raises(ParseError, match="Ethernet1/1.100"):
        runtime.parse("nxos", command, raw.replace(row, f"{row}\n{row}", 1))


@pytest.mark.parametrize("replacement", ["", "Total number of neighbors: --"])
def test_ospf_neighbor_missing_total(runtime: Muninn, replacement: str) -> None:
    """Do not infer a total from the number of interfaces."""
    cmd = "show ip ospf neighbors"
    raw = _capture(cmd).replace("Total number of neighbors: 5", replacement)
    process = runtime.parse("nxos", cmd, raw)["vrfs"]["blue"]["processes"]["100"]
    assert "total_neighbors" not in process
    assert len(process["neighbors"]) == 5


def test_ospf_neighbor_zero_total(runtime: Muninn) -> None:
    """An explicit zero establishes an empty table even without headings."""
    cmd = "show ip ospf neighbor"
    raw = (
        _capture(cmd)
        .partition("Neighbor ID")[0]
        .replace("neighbors: 3", "neighbors: 0")
    )
    process = runtime.parse("nxos", cmd, raw)["vrfs"]["default"]["processes"][
        "DC_UNDERLAY"
    ]
    assert process == {"total_neighbors": 0, "neighbors": {}}


def test_wrapped_location(runtime: Muninn) -> None:
    """Handle the same wrap in both commands with a sham-link neighbor."""
    cmd = "show ip ospf neighbors detail"
    raw = _capture(cmd).replace("interface address 10.229.11.11", "interface address -")
    wrapped = raw.replace("-10.229.11.11", "\n-10.229.11.11")
    result = runtime.parse("nxos", cmd, wrapped)
    assert result == runtime.parse("nxos", cmd, raw)
    peers = result["vrfs"]["VRF1"]["processes"]["1"]["neighbors"]
    assert (
        "address" not in peers["SL1-0.0.0.0-10.151.22.22-10.229.11.11"]["10.229.11.11"]
    )


def test_ospf_area_placeholders(runtime: Muninn) -> None:
    """Keep the remaining area and range values."""
    cmd = "show ip ospf"
    raw = (
        _capture(cmd)
        .replace("1 normal", "- normal")
        .replace("configured 33", "configured N/A")
    )
    raw = raw.replace("0.001386s", "-")
    process = runtime.parse("nxos", cmd, raw)["vrfs"]["default"]["processes"]["1"]
    assert process["area_counts"] == {"total": 1, "stub": 0, "nssa": 0}
    area = process["areas"]["0.0.0.0"]
    assert "last_spf_seconds" not in area
    assert "configured_cost" not in area["ranges"]["10.4.1.0/24"]


def test_short_lsa(runtime: Muninn) -> None:
    """Keep link rows when a header line is absent and metrics are unavailable."""
    cmd = "show ip ospf database router detail"
    raw = (
        _capture(cmd)
        .replace("Checksum: 0x6029", "")
        .replace("LS age: 723", "LS age: -")
    )
    raw = raw.replace("TOS metrics: 0", "TOS metrics: -").replace(
        "Metric: 1\n", "Metric: N/A\n"
    )
    process = runtime.parse("nxos", cmd, raw)["vrfs"]["default"]["processes"]["1"]
    lsa = process["areas"]["0.0.0.0"]["router"]["10.4.1.1"]["10.4.1.1"]
    assert "age" not in lsa and "checksum" not in lsa
    link = lsa["links"]["10.1.2.1"]["10.1.2.1"]
    assert "tos_metric_count" not in link and "tos_metrics" not in link


def test_ldp_empty_fields(runtime: Muninn) -> None:
    """Leave missing final fields unset and exclude piped commands."""
    cmd = "show ip ospf mpls ldp interface"
    raw = (
        _capture(cmd)
        .replace("area 0.0.0.0", "area")
        .replace("BDR, Network type BROADCAST", "IDLE, Network type")
    )
    result = runtime.parse("nxos", cmd + " Eth2/2", raw)
    entry = result["vrfs"]["default"]["processes"]["1"]["interfaces"]["Ethernet2/2"]
    assert entry["state"] == "IDLE"
    assert "network_type" not in entry and "area" not in entry
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", cmd + " Eth2/2|count", raw)


def test_sparse_rip_interface(runtime: Muninn) -> None:
    """Omit blank fields and absent split horizon on a down interface."""
    cmd = "show ip rip interface"
    raw = _capture(cmd).replace("10.1.3.1/24, metric 1, split-horizon", "-, metric -")
    raw = raw.replace("Keychain: 1", "Keychain:").replace(
        "RIP state : up", "RIP state : down"
    )
    process = runtime.parse("nxos", cmd, raw)["vrfs"]["default"]["processes"]["rip-1"]
    assert process["interfaces"]["Ethernet1/2.100"] == {
        "protocol": "up",
        "link": "up",
        "admin": "up",
        "state": "down",
        "authentication_mode": "none",
    }


@pytest.mark.parametrize(
    ("cmd", "label", "value"),
    [
        ("show ip ospf database external detail", "Forward Address:", "0.0.0.0"),
        ("show ip ospf database external detail", "Network Mask:", "/32"),
        ("show ip ospf database network detail", "Network Mask:", "/24"),
        ("show ip ospf database network detail", "Length:", "32"),
        ("show ip ospf sham-links", "Destination IP address:", "10.229.11.11"),
    ],
)
def test_missing_value(runtime: Muninn, cmd: str, label: str, value: str) -> None:
    """A placeholder should have the same effect as an absent optional line."""
    raw = _capture(cmd)
    row = f"{label} {value}"
    assert row in raw
    absent = runtime.parse("nxos", cmd, raw.replace(row, ""))
    assert runtime.parse("nxos", cmd, raw.replace(row, f"{label} --")) == absent


@pytest.mark.parametrize(
    ("cmd", "value", "collection", "key"),
    [
        ("show ip ospf sham-links", "up", "sham_links", "line_protocol"),
        ("show ip ospf virtual-links", "up", "virtual_links", "status"),
        ("show ip rip", "ALL", "redistributing", "policy"),
    ],
)
def test_missing_attributes(
    runtime: Muninn, cmd: str, value: str, collection: str, key: str
) -> None:
    """Keep the identifier when an attribute is unavailable."""
    raw = _capture(cmd)
    expected = runtime.parse("nxos", cmd, raw)
    for vrf in expected["vrfs"].values():
        for process in vrf["processes"].values():
            for entry in process[collection].values():
                if entry[key] == value:
                    del entry[key]
    edited = raw.replace(f" {value}\n", " not set\n")
    assert runtime.parse("nxos", cmd, edited) == expected
