"""IOS-XR routing and platform edge cases using captured replies."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "cisco_iosxr"
_PCC = "show_segment-routing_traffic-eng_pcc_lsp"
_OSPF = "show_ospf_process_vrf_interface"


def _fixture(directory: str) -> tuple[str, str]:
    folder = _ROOT / directory
    override = folder / "command.txt"
    command = (
        override.read_text().strip()
        if override.exists()
        else directory.replace("_", " ")
    )
    return command, next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("directory", "marker"),
    [
        ("admin_show_diag_chassis", "CLEI:"),
        ("show_lslib_cache_ospf_1_links_attributes", ".43.5f."),
        (
            "show_lslib_server_topology-db_protocol_ospf_instance-id_0_nlri-type_link_detail",
            "0, ospf",
        ),
        ("show_mrib_evpn_bucket-db", "Bundle-Ether1"),
        (_OSPF, "Neighbor Count"),
        ("show_ospfv3_database_prefix_adv-router_10.0.0.3", "Prefix Length:"),
        ("show_ospfv3_vrf_all-inclusive_database_ext-router", "Optical Info:"),
        ("show_pce_ipv4_prefix", "ISIS system ID:"),
        ("show_pool_ipv4_name", "Free Addresses"),
        ("show_rib_ipv6_iid_all", "0xa000002"),
        (
            "show_segment-routing_mapping-server_prefix-sid-map_ipv4_detail",
            "Last Prefix",
        ),
        (_PCC, "State:"),
        ("show_shmwin_summary_location", "subdb_co_tbl     71"),
        ("show_traffic-collector_ipv4_counters_prefix_detail", "23:01 -"),
    ],
)
def test_unreadable_row(runtime: Muninn, directory: str, marker: str) -> None:
    """Include the offending row when a known section contains unreadable data."""
    command, text = _fixture(directory)
    row = next(line for line in text.splitlines() if marker in line)
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("ios-xr", command, text.replace(row, "broken row", 1))


def test_down_lsp(runtime: Muninn) -> None:
    """A down path can lack setup and binding SID information."""
    command, text = _fixture(_PCC)
    text = text.split("Setup type:")[0].replace("Operation up", "Operation down")
    policies = runtime.parse("ios-xr", command, text)["policies"]
    path = next(iter(policies.values()))["0"]
    assert path["operational_state"] == "down"
    assert "setup_type" not in path and "binding_sid" not in path


def test_vrf_identity(runtime: Muninn) -> None:
    """An interface can repeat across VRFs but cannot overwrite its own entry."""
    command, text = _fixture(_OSPF)
    second = text.replace("VRF_1", "blue").replace("GigabitEthernet", "Gi")
    result = runtime.parse("ios-xr", command, text + "\n" + second)
    assert result["vrfs"]["blue"] == result["vrfs"]["VRF_1"]
    with pytest.raises(ParseError, match="GigabitEthernet"):
        runtime.parse("ios-xr", command, text + "\n" + second.replace("blue", "VRF_1"))


def test_duplicate_bucket(runtime: Muninn) -> None:
    """Reject a repeated bucket key even if its state changed."""
    command, text = _fixture("show_mrib_evpn_bucket-db")
    row = next(line for line in text.splitlines() if "Forward" in line)
    with pytest.raises(ParseError, match="Pending"):
        runtime.parse(
            "ios-xr", command, text + "\n" + row.replace("Forward", "Pending")
        )


@pytest.mark.parametrize(
    "directory", ["show_protocols_bgp", "show_protocols_ospf", "show_ospf_interface"]
)
def test_released_output(runtime: Muninn, directory: str) -> None:
    """Extra detail lines remain tolerated in released command output."""
    command, text = _fixture(directory)
    expected = runtime.parse("ios-xr", command, text)
    assert (
        runtime.parse("ios-xr", command, text + "\n  Extra detail: enabled") == expected
    )


def test_sparse_buckets(runtime: Muninn) -> None:
    """Keep blank uptime and delete fields separate on wrapped interfaces."""
    command, text = _fixture("show_mrib_evpn_bucket-db")
    name = "HundredGigabitEthernet0/0/0/1.2"
    text = text.replace("Bundle-Ether1                  ", name + "\n" + " " * 31)
    text = text.replace("01:56:04", " " * 8, 1).replace("N\n", "\n", 2)
    buckets = runtime.parse("ios-xr", command, text)["interfaces"][name]["buckets"]
    assert buckets["0"] == {"state": "Forward"}
    assert buckets["1"] == {"state": "Blocked", "uptime": "01:56:04"}


def test_sparse_iid(runtime: Muninn) -> None:
    """A wide context shifts the columns together even when state is blank."""
    command, text = _fixture("show_rib_ipv6_iid_all")
    text = text.replace("esi=0194", "esi=\r\n  0194").replace("InUse", " " * 5)
    text = text.replace("Y ", "", 1)
    iids = runtime.parse("ios-xr", command, text)["iids"]
    assert "rw" not in iids["0xa000001"]
    entry = iids["0xa000002"]
    assert "state" not in entry and entry["rw"] == "Y"
    assert "esi=0194" in entry["context"]


def test_sparse_windows(runtime: Muninn) -> None:
    """Blank owner and timestamp cells leave the usage and peak intact."""
    command, text = _fixture("show_shmwin_summary")
    text = text.replace("159", "   ").replace("--/--/---- --:--:--", "")
    text = text.replace("1536 MBytes", "- MBytes").replace("984 MBytes", "N/A MBytes")
    result = runtime.parse("ios-xr", command, text)
    assert "size_mb" not in result["virtual_memory"] and "total_usage_mb" not in result
    window = result["windows"]["subdb_sco_tbl"]
    assert "owner" not in window and "peak_timestamp" not in window
    assert window["usage_kb"] == 3 and window["peak_kb"] == 0


@pytest.mark.parametrize("gap", ["", "\n" + " " * 17])
def test_wide_window(runtime: Muninn, gap: str) -> None:
    """A window name can fill its column or occupy a separate line."""
    command, text = _fixture("show_shmwin_summary")
    name = "subsession_database"
    text = text.replace("subsession_db    ", name + gap).replace(
        '"subsession_db"', f'"{name}"'
    )
    assert runtime.parse("ios-xr", command, text)["windows"][name]["id"] == 81


def test_partial_board(runtime: Muninn) -> None:
    """Do not require dev or store a placeholder revision."""
    text = (_ROOT / "admin_show_diag_chassis/002_main/input.txt").read_text()
    text = text.replace("dev 079239", "").replace("rev B0", "rev --")
    rack = runtime.parse("ios-xr", "admin show diag chassis", text)["racks"]["0"]
    assert "pca_revision" not in rack
    assert "dev" not in rack["main"] and "revision" not in rack["main"]
    with pytest.raises(ParseError, match="pca_number"):
        runtime.parse("ios-xr", "admin show diag chassis", text + "\nPCA Number: 73-1")


def test_optional_range_details(runtime: Muninn) -> None:
    """A range may lack a default router and blocked indicator."""
    command, text = _fixture("show_pool_ipv4_name")
    text = text.replace("Default Router     :  0.0.0.0", "").split("Blocked")[0]
    vrfs = runtime.parse("ios-xr", command, text)["vrfs"]
    entry = vrfs["default"]["CATL_POOL"]["ranges"]["192.168.1.2"]
    assert "default_router" not in entry and "blocked" not in entry
    assert entry["free_addresses"] == 253


def test_pce_identity(runtime: Muninn) -> None:
    """Use TE router IDs independently of node numbering and omit absent domains."""
    command, text = _fixture("show_pce_ipv4_prefix")
    text = text.replace("Node 1", "Node 42").replace(
        "65001 domain ID: 1111", "1.101 domain ID: -", 1
    )
    node = runtime.parse("ios-xr", command, text)["nodes"]["192.168.0.4"]
    assert node["node_number"] == 42
    assert node["isis_systems"]["1921.68ff.1004"]["level-1"]["domain_ids"] == {
        "1.101": []
    }
    with pytest.raises(ParseError, match="192.168.0.4"):
        runtime.parse("ios-xr", command, text.replace("192.168.0.1", "192.168.0.4"))


def test_idle_lsp(runtime: Muninn) -> None:
    """Retain state when a path has no endpoints yet."""
    command, text = _fixture(_PCC)
    text = text.split("  Source")[0] + "  State: Admin up, Operation Idle"
    policies = runtime.parse("ios-xr", command, text)["policies"]
    assert next(iter(policies.values()))["0"] == {
        "admin_state": "up",
        "operational_state": "Idle",
    }


def test_wrapped_link(runtime: Muninn) -> None:
    """Rejoin the remote descriptor without inferring a retrieval count."""
    command, text = _fixture("show_lslib_cache_ospf_1_links_attributes")
    text = text.replace("[R[c", "\r\n   [R[c").replace("Retrieved 6", "Retrieved --")
    result = runtime.parse("ios-xr", command, text)
    assert "retrieved_entries" not in result
    assert len(result["links"]["0x0"]) == 6


def test_missing_lengths(runtime: Muninn) -> None:
    """Preserve a link with a placeholder attribute length."""
    command, text = _fixture(
        "show_lslib_server_topology-db_protocol_ospf_instance-id_0_nlri-type_link_detail"
    )
    links = runtime.parse("ios-xr", command, text.replace("51 bytes", "- bytes"))[
        "links"
    ]
    link = links["0x0"]["99.1.2.1"]["99.1.2.2"]
    assert "attribute_length_bytes" not in link and link["nlri_length_bytes"] == 99


def test_missing_link_numbers(runtime: Muninn) -> None:
    """Missing peer ID and sub-TLV count do not hide optical data."""
    command, text = _fixture("show_ospfv3_vrf_all-inclusive_database_ext-router")
    text = text.replace(
        "Neighbor Interface ID: 16", "Neighbor Interface ID: N/A"
    ).replace("Number of sub-TLVs: 1", "Number of sub-TLVs: -")
    vrfs = runtime.parse("ios-xr", command, text)["vrfs"]
    link = vrfs["default"]["1"]["areas"]["0"]["0"]["1.1.1.1"]["links"]["109"]
    assert "neighbor_interface_id" not in link and "sub_tlv_count" not in link
    assert link["sub_tlvs"]["32770"]["enterprise_number"] == 9


def test_missing_interval_count(runtime: Muninn) -> None:
    """Retain the rates if the collection count is unavailable."""
    command, text = _fixture("show_traffic-collector_ipv4_counters_prefix_detail")
    prefixes = runtime.parse("ios-xr", command, text.replace("last 5", "last --"))[
        "prefixes"
    ]
    base = prefixes["10.4.1.10/32"]["base"]
    assert "collection_intervals" not in base and base["packet_rate_pps"] == 9496937


def test_scoped_placeholders(runtime: Muninn) -> None:
    """Absent VRF interface flags must not turn into explicit negative answers."""
    command, text = _fixture(_OSPF)
    text = text.replace("reference No", "reference -").replace("sync Yes", "sync N/A")
    process = runtime.parse("ios-xr", command, text)["vrfs"]["VRF_1"]["1"]
    interface = next(iter(process["interfaces"].values()))
    assert "forward_reference" not in interface and "rib_lc_sync" not in interface
    assert interface["unnumbered"] is False


def test_unscoped_flags(runtime: Muninn) -> None:
    """Nonword flags in unscoped replies still leave those lines unparsed."""
    _, text = _fixture(_OSPF)
    text = text.replace(", VRF VRF_1", "").replace("reference No", "reference -")
    text = text.replace("sync Yes", "sync N/A")
    result = runtime.parse("ios-xr", "show ospf interface", text)
    entry = next(iter(result["processes"]["1"]["interfaces"].values()))
    assert "unnumbered" not in entry and "rib_lc_sync" not in entry
