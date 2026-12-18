"""Check IOS-XR OSPF command selectors against captured output."""

import json
from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

FIXTURES = Path(__file__).parent / "parsers" / "cisco_iosxr"


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Load the registered parsers once."""
    runtime = Muninn()
    runtime.load_builtin_parsers()
    return runtime


@pytest.mark.parametrize("selector", ["", " 1", " vrf default", " 1 vrf default"])
def test_database_summary(runtime: Muninn, selector: str) -> None:
    """Resolve database summary separately from the process summary command."""
    directory = (
        FIXTURES / "show_ospf_vrf_all-inclusive_database_summary/001_summary_details"
    )
    output = (directory / "input.txt").read_text()
    command = f"show ospf{selector} database summary"
    assert runtime.parse("ios-xr", command, output) == json.loads(
        (directory / "expected.json").read_text()
    )


@pytest.mark.parametrize(
    "selector",
    [
        "neighbor detail",
        "37 neighbor detail Bundle-Ether34",
        "vrf all-inclusive neighbor 10.0.0.4 detail Bundle-Ether34",
        "37 vrf default neighbor Bundle-Ether34 detail",
    ],
)
def test_neighbor_detail(runtime: Muninn, selector: str) -> None:
    """Accept interface selectors on either side of detail."""
    directory = (
        FIXTURES / "show_ospf_neighbor_Bundle-Ether34_detail/001_bundle_neighbor"
    )
    output = (directory / "input.txt").read_text()
    assert runtime.parse("ios-xr", f"show ospf {selector}", output) == json.loads(
        (directory / "expected.json").read_text()
    )


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show ospf 1 summary", "LSA Type"),
        ("show ospf vrf all-inclusive", "Threshold for warning message"),
        ("show ospf vrf all-inclusive virtual-links", "Clear text authentication"),
    ],
)
def test_duplicate_fields(runtime: Muninn, command: str, marker: str) -> None:
    """Repeated fields must not silently replace earlier values."""
    directory = FIXTURES / command.replace(" ", "_")
    output = next(directory.glob("001_*/input.txt")).read_text()
    line = next(line for line in output.splitlines() if marker in line)
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, output.replace(line, f"{line}\n{line}"))


def test_optional_lsa_age(runtime: Muninn) -> None:
    """An omitted age leaves the identified external LSA intact."""
    directory = FIXTURES / "show_ospf_vrf_all-inclusive_database_external"
    fixture = directory / "001_external_details"
    output = (fixture / "input.txt").read_text()
    expected = json.loads((fixture / "expected.json").read_text())
    del expected["vrfs"]["default"]["1"]["external"]["10.94.44.44"]["10.64.4.4"]["age"]
    assert (
        runtime.parse(
            "ios-xr", "show ospf database external", output.replace("LS age: 608", "")
        )
        == expected
    )


@pytest.mark.parametrize("source", ["static", "bgp 64512.8"])
def test_redistribution_source(runtime: Muninn, source: str) -> None:
    """Keep protocol names beyond the two examples in the captures."""
    directory = FIXTURES / "show_ospfv3_200/001_v3_traps"
    output = (directory / "input.txt").read_text()
    expected = json.loads((directory / "expected.json").read_text())
    expected["vrfs"]["default"]["200"]["redistributed"] = [source]
    assert (
        runtime.parse("ios-xr", "show ospfv3 200", output.replace("connected", source))
        == expected
    )


def test_missing_interface(runtime: Muninn) -> None:
    """A placeholder is not an interface name."""
    directory = FIXTURES / "show_ospfv3_database/001_v3_link_states"
    output = (directory / "input.txt").read_text()
    expected = json.loads((directory / "expected.json").read_text())
    links = expected["processes"]["mpls1"]["areas"]["0"]["Link (Type-8)"]
    del links["10.94.1.1"]["7"]["interface"]
    assert (
        runtime.parse(
            "ios-xr", "show ospfv3 database", output.replace("Gi0/0/0/0", "-", 1)
        )
        == expected
    )


@pytest.mark.parametrize("suffix", ["", " E extra"])
def test_router_columns(runtime: Muninn, suffix: str) -> None:
    """A missing or extra column makes the router row unusable."""
    directory = FIXTURES / "show_ospfv3_database/001_v3_link_states"
    output = (directory / "input.txt").read_text()
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xr", "show ospfv3 database", output.replace(" E\n", suffix + "\n", 1)
        )


def _capture(command: str, number: int = 1) -> str:
    directory = FIXTURES / command.replace(" ", "_")
    return next(directory.glob(f"{number:03}_*/input.txt")).read_text()


OPAQUE = "show ospf vrf all-inclusive database opaque-area"


@pytest.mark.parametrize(
    "kind", ["network", "external", "router", "summary", "opaque-area"]
)
def test_lsa_boundaries(runtime: Muninn, kind: str) -> None:
    """Wrapped options survive and an unfamiliar table owns its own rows."""
    command = f"show ospf vrf all-inclusive database {kind}"
    output = _capture(command)
    wrapped = output.replace("TOS-capability, ", "TOS-capability,\n    ", 1)
    assert wrapped != output
    extra = "\nVendor Specific Link States (Area 0)\nLS age: 1\nLength: 100"
    assert runtime.parse("ios-xr", command, wrapped + extra) == runtime.parse(
        "ios-xr", command, output
    )


@pytest.mark.parametrize(
    ("command", "before", "after"),
    [
        ("show ospf vrf all-inclusive virtual-links", ", Wait ", ",\n    Wait "),
        ("show ospf vrf all-inclusive sham-links", ", Wait ", ",\n    Wait "),
        ("show ospf 200", ". Checksum Sum ", ".\n    Checksum Sum "),
        ("show ospfv3 200", ". Checksum Sum ", ".\n    Checksum Sum "),
        (OPAQUE, "  Priority 1 :", "\n  Priority 1 :"),
    ],
)
def test_wrapped_values(runtime: Muninn, command: str, before: str, after: str) -> None:
    """Wrapping leaves all values in the same record."""
    output = _capture(command)
    assert before in output
    assert runtime.parse(
        "ios-xr", command, output.replace(before, after)
    ) == runtime.parse("ios-xr", command, output)


def test_link_counts(runtime: Muninn) -> None:
    """Keep printed totals even when the capture has fewer links and priorities."""
    output = _capture(OPAQUE).replace("Number of Links : 1", "Number of Links : 3")
    output = output.replace("Number of Priority : 8", "Number of Priority : 11")
    db = runtime.parse("ios-xr", OPAQUE, output)["vrfs"]["default"]["1"]
    lsas = db["areas"]["0"]["Type-10 Opaque Link Area"]
    entry = lsas["10.1.0.1"]["10.4.1.1"]
    assert entry["link_count"] == 3
    link = entry["te_links"]["10.1.4.4"]["10.1.4.1"]
    assert link["priority_count"] == 11
    assert len(link["priority_bandwidth_bytes_per_second"]) == 8


@pytest.mark.parametrize("version", ["", "v3"])
def test_neighbor_continuation(runtime: Muninn, version: str) -> None:
    """Preserve repeated options, observed neighbors and independent totals."""
    command = f"show ospf{version} vrf all-inclusive neighbor detail"
    output = _capture(command, 2 if version else 1)
    output = output.replace("count: 1", "count: 7")
    output = output.replace("Options is 0x", "Options is A,\n   B\nOptions is 0x", 1)
    output = output.replace("fe80::2ac7:ceff:febd:7c23", "2001:db8::f")
    vrfs = runtime.parse("ios-xr", command, output)["vrfs"]
    process = next(iter(next(iter(vrfs.values())).values()))
    assert process["total_neighbor_count"] == 7
    assert len(process["neighbors"]) == 1
    neighbor = next(iter(next(iter(process["neighbors"].values())).values()))
    assert neighbor["options"].startswith("A, B 0x")
    if version:
        assert neighbor["link_local_address"] == "2001:db8::f"


def test_summary_type(runtime: Muninn) -> None:
    """Punctuation in the LSA type is part of the name."""
    command = "show ospf 1 summary"
    output = _capture(command).replace("Type-7 Ext", "Type-7+Ext")
    entry = runtime.parse("ios-xr", command, output)["vrfs"]["default"]["1"]
    assert entry["lsa_counts"]["Type-7+Ext"] == 0


def test_v3_tables(runtime: Muninn) -> None:
    """Repeated sections merge while other kinds stay separate."""
    command = "show ospfv3 database"
    output = _capture(command).replace(" E\n", " E,\n    B\n", 1)
    output = output.replace(
        "10.145.95.95", "Router Link States (Area 0)\n10.145.95.95", 1
    )
    output += "\nAS External Link States\n10.0.0.1 22 0x80000001 1 2 3 4"
    db = runtime.parse("ios-xr", command, output)["processes"]["mpls1"]
    routers = db["areas"]["0"]["Router"]
    assert len(routers) == 3
    assert routers["10.94.1.1"]["0"]["bits"] == "E, B"


def test_opaque_extensions(runtime: Muninn) -> None:
    """Unknown TLVs cannot overwrite LSA or sibling fields."""
    output = _capture(OPAQUE, 4)
    wrapped = output.replace("2e 30", "2e\n    30")
    extra = (
        "\nVendor TLV: Length: 8\nLength: 8\nType: private"
        "\nSID sub-TLV: Length 3\nLabel: other"
    )
    assert runtime.parse("ios-xr", OPAQUE, wrapped + extra) == runtime.parse(
        "ios-xr", OPAQUE, output
    )


def test_prefix_sids(runtime: Muninn) -> None:
    """Distinct prefixes and algorithms can repeat within one LSA."""
    output = _capture(OPAQUE, 2)
    start = output.index("Extended Prefix Range TLV:")
    end = output.index("LS age:", start)
    prefix = output[start:end].replace("10.246.254.0/32", "2001:db8::/64")
    sid = prefix[prefix.index("SID sub-TLV:") :].replace(
        "Algo      : 0", "Algo      : 1"
    )
    output = output[:end] + prefix + sid.replace("1028", "2001:db8::1") + output[end:]
    start = output.index("Segment Routing Range TLV:")
    end = output.index("Node MSD TLV:", start)
    block = output[start:end].replace("Label: 16000", "Label: implicit-null")
    output = output[:end] + block + output[end:]
    db = runtime.parse("ios-xr", OPAQUE, output)["vrfs"]["default"]["64577"]
    lsas = db["areas"]["0"]["Type-10 Opaque Link Area"]
    info = lsas["10.16.0.0"]["10.154.219.84"]["tlvs"]
    assert set(info["Segment Routing Range"]) == {"16000", "implicit-null"}
    entry = lsas["10.49.0.1"]["10.154.219.84"]["tlvs"]["Extended Prefix Range"]
    assert set(entry) == {"10.246.254.0/32", "2001:db8::/64"}
    sids = entry["2001:db8::/64"]["sub_tlvs"]["SID"]["0"]
    assert sids["0"]["sid_index"] == "1028"
    assert sids["1"]["sid_index"] == "2001:db8::1"


def test_parallel_tlvs(runtime: Muninn) -> None:
    """Parallel links and multiple adjacency labels retain separate attributes."""
    output = _capture(OPAQUE, 2)
    start = output.index("Extended Link TLV:")
    end = output.index("LS age:", start)
    link = output[start:end].replace("172.16.0.91", "172.16.0.93")
    adj = link[link.index("Adj sub-TLV:") : link.index("Local-ID Remote-ID")]
    link += adj.replace("100479", "implicit-null").replace("0x60", "0x20,\n    X")
    output = output[:end] + link + output[end:]
    db = runtime.parse("ios-xr", OPAQUE, output)["vrfs"]["default"]["64577"]
    lsas = db["areas"]["0"]["Type-10 Opaque Link Area"]
    entry = lsas["10.64.0.78"]["10.154.219.85"]["tlvs"]["Extended Link"]
    links = entry["10.154.219.57"]
    assert set(links["172.16.0.91"]["sub_tlvs"]["Adj"]) == {"100479"}
    labels = links["172.16.0.93"]["sub_tlvs"]["Adj"]
    assert labels["implicit-null"]["flags"] == "0x20, X"
    assert labels["100479"]["flags"] == "0x60"


def test_neighbor_address(runtime: Muninn) -> None:
    """Preserve the address separately from the dotted router ID."""
    command = "show ospf vrf all-inclusive neighbor detail"
    output = _capture(command).replace(
        "interface address 10.1.1.8", "interface address fe80::1"
    )
    process = runtime.parse("ios-xr", command, output)["vrfs"]["default"]["1"]
    neighbors = process["neighbors"]["GigabitEthernet0/0/0/0"]
    assert neighbors["10.1.1.1"]["address"] == "fe80::1"


def test_process_wording(runtime: Muninn) -> None:
    """Keep leading settings and omit unfamiliar or incomplete readings."""
    command = "show ospfv3 200"
    output = _capture(command)
    output = output.replace("Reference bandwidth 100", "Bandwidth selected by policy")
    output = output.replace("warning message 75%", "warning message not configured")
    output = output.replace("delay 50 msecs", "delay 50 seconds")
    output = output.replace("paths 64", "paths 64K")
    entry = runtime.parse("ios-xr", command, output)["vrfs"]["default"]["200"]
    assert entry["auto_cost"] == "enabled"
    assert "reference_bandwidth" not in entry
    assert "redistribution_warning_percent" not in entry
    assert "initial_spf_delay_ms" not in entry
    assert "maximum_paths" not in entry
    assert entry["maximum_interfaces"] == 1024


def test_process_nsf(runtime: Muninn) -> None:
    """A restart description may follow the NSF status."""
    command = "show ospf 200"
    output = _capture(command).replace(
        "Non-Stop Forwarding enabled",
        "Non-Stop Forwarding enabled, last NSF restart 00:18:16 ago",
    )
    assert runtime.parse("ios-xr", command, output) == runtime.parse(
        "ios-xr", command, _capture(command)
    )


def test_link_wording(runtime: Muninn) -> None:
    """Optional status descriptions may change independently."""
    command = "show ospf vrf all-inclusive virtual-links"
    output = _capture(command)
    output = output.replace("last NSF restart", "restart recorded")
    output = output.replace(
        "authentication enabled", "authentication is enabled, active"
    )
    output = output.replace("Wait 16, Retransmit 44", "remaining timers unavailable")
    link = runtime.parse("ios-xr", command, output)["vrfs"]["default"]["1"]["OSPF_VL0"]
    assert link["nsf"] == "enabled"
    assert "last_nsf_restart" not in link
    assert link["authentication_status"] == "enabled"
    assert (link["hello"], link["dead"]) == (4, 16)
    assert "wait" not in link
    assert "retransmit" not in link


def test_neighbor_wording(runtime: Muninn) -> None:
    """Retain the interface and recognized portion of a status line."""
    command = "show ospf vrf all-inclusive neighbor detail"
    output = _capture(command).replace("6 state changes", "stable")
    output = output.replace("Mode: Default", "mode unchanged")
    output = output.replace("Total neighbor count: 1", "Total neighbor count: pending")
    process = runtime.parse("ios-xr", command, output)["vrfs"]["default"]["1"]
    neighbor = process["neighbors"]["GigabitEthernet0/0/0/0"]["10.1.1.1"]
    assert neighbor["state"] == "FULL"
    assert neighbor["priority"] == 1
    assert neighbor["bfd"] == "enabled"
    assert "bfd_mode" not in neighbor
    assert "state_changes" not in neighbor
    assert "total_neighbor_count" not in process


def test_summary_wording(runtime: Muninn) -> None:
    """A description outside the counts must not invalidate the table."""
    command = "show ospf 1 summary"
    output = _capture(command).replace("interfaces up 4", "interfaces up unavailable")
    output += "\nStatus : converging\n"
    summary = runtime.parse("ios-xr", command, output)["vrfs"]["default"]["1"]
    assert "interfaces_up" not in summary
    assert summary["interfaces"] == 4
    assert summary["lsa_counts"]["Router"] == 9
    assert "Status" not in summary["lsa_counts"]


def test_router_bits(runtime: Muninn) -> None:
    """The Bits column spans the remainder of the row."""
    command = "show ospfv3 database"
    output = _capture(command).replace(" E\n", " E   B V\n", 1)
    output += "\nRevision 2 0x0023 active\n"
    db = runtime.parse("ios-xr", command, output)["processes"]["mpls1"]
    row = db["areas"]["0"]["Router"]["10.94.1.1"]["0"]
    assert row["bits"] == "E   B V"
    assert row["link_count"] == 2


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("OSPF Router with ID", "OSPF Router with ID invalid"),
        ("Advertising Router: 10.64.4.4", "Advertising Router: unknown"),
        ("Length: 36", "Length: 36\nLength: 37"),
    ],
)
def test_database_structure(runtime: Muninn, before: str, after: str) -> None:
    """Header, identity and duplicate failures remain fatal."""
    command = "show ospf vrf all-inclusive database external"
    output = _capture(command)
    assert before in output
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, output.replace(before, after))
