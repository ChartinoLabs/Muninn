"""Edge cases for the IOS-XE mDNS service discovery captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, case: str = "001") -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "controller detail",
        "controller statistics",
        "controller summary",
        "location-group detail",
        "query-db",
        "sdg service-peer summary",
        "service-list",
        "service-peer statistics",
        "service-policy association role",
        "service-policy association vlan",
        "sp-sdg statistics",
        "statistics cache all",
        "statistics cache vlan 1102",
        "statistics interface vlan 330",
        "statistics vlan 1101",
        "summary",
    ],
)
def test_unreadable_row(runtime: Muninn, suffix: str) -> None:
    """Report an unreadable row even after valid entries."""
    command = f"show mdns-sd {suffix}"
    text = _capture(command).removesuffix("C9300_48U_SP#\n")
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, text + "\nbad row")


def test_down_controller(runtime: Muninn) -> None:
    """Keep an unfamiliar state without requiring the service sections."""
    command = "show mdns-sd controller detail"
    text = _capture(command).split("Hello Timer")[0]
    text = text.replace("UP", "DOWN (retrying)").replace("44844", "N/A")
    controller = runtime.parse("iosxe", command, text)["controllers"][
        "DNAC-CONTROLLER-POLICY"
    ]
    assert controller["state"] == "DOWN (retrying)"
    assert "source_port" not in controller
    assert "service_query" not in controller


def test_duplicate_query(runtime: Muninn) -> None:
    """Reject a repeated client and VLAN under the same PTR name."""
    command = "show mdns-sd query-db"
    text = _capture(command).rstrip()
    with pytest.raises(ParseError, match="Duplicate entry"):
        runtime.parse("iosxe", command, text + "\n" + text.splitlines()[-1])


def test_another_vlan_and_query_type(runtime: Muninn) -> None:
    """Preserve new query types and omit an unavailable counter."""
    text = _capture("show mdns-sd statistics vlan 1101")
    text = text.replace("Vl1101", "Vl271").replace("ANY", "OTHER").replace("3804", "-")
    result = runtime.parse("iosxe", "show mdns-sd statistics vlan 271", text)
    counts = result["interfaces"]["VLAN271"]["query_types"]
    assert counts["OTHER"] == 0
    assert "PTR" not in counts


def test_duplicate_missing_counter(runtime: Muninn) -> None:
    """A placeholder still occupies its query type row."""
    command = "show mdns-sd statistics vlan 1101"
    text = _capture(command).replace("3804", "-\n  PTR : 5")
    with pytest.raises(ParseError, match="PTR : 5"):
        runtime.parse("iosxe", command, text)


def test_extra_service_column(runtime: Muninn) -> None:
    """An extra cell on a continuation row cannot start a new list."""
    command = "show mdns-sd service-list"
    text = _capture(command).replace("apple-remote-login", "apple-remote-login extra")
    with pytest.raises(ParseError, match="apple-remote-login extra"):
        runtime.parse("iosxe", command, text)


def test_missing_timer_with_units(runtime: Muninn) -> None:
    """Omit a missing interval even when the CLI prints the unit."""
    command = "show mdns-sd summary"
    text = _capture(command).replace("40sec", "N/A Seconds")
    assert "service_receiver_purge_timer" not in runtime.parse("iosxe", command, text)


@pytest.mark.parametrize(
    ("suffix", "label"),
    [
        ("controller summary", "Port"),
        ("controller detail", "Service Buffer"),
        ("controller statistics", "Total messages sent"),
        ("location-group detail", "Trusted Trunks"),
    ],
)
def test_duplicate_after_placeholder(runtime: Muninn, suffix: str, label: str) -> None:
    """A placeholder still reserves its label."""
    command = f"show mdns-sd {suffix}"
    text = _capture(command).replace(label, f"{label} : --\n{label}", 1)
    with pytest.raises(ParseError, match=label):
        runtime.parse("iosxe", command, text)


def test_unset_controller_fields(runtime: Muninn) -> None:
    """Blank settings and multiword placeholders leave adjacent values intact."""
    command = "show mdns-sd controller detail"
    text = _capture(command).replace("44844", "").replace("WIDE-AREA-POLICY", "")
    text = text.replace(text.splitlines()[4], "Uptime not set")
    entry = runtime.parse("iosxe", command, text)["controllers"][
        "DNAC-CONTROLLER-POLICY"
    ]
    assert entry["state"] == "UP"
    assert "source_port" not in entry and "uptime" not in entry
    assert "filter" not in entry["service_announcement"]


def test_location_group_ports(runtime: Muninn) -> None:
    """Keep wrapped ports with their group and preserve an empty group."""
    command = "show mdns-sd location-group detail"
    text = _capture(command).replace(" Twe1/0/24,", "\n" + " " * 48 + "Twe1/0/24,")
    text = text.replace("1          0", "           0", 1).replace("Twe1/0/7,", "")
    vlans = runtime.parse("iosxe", command, text)["vlans"]
    assert "number_of_lgs" not in vlans["2801"]
    assert vlans["2801"]["location_groups"]["0"][-1] == "TwentyFiveGigE1/0/24"
    assert vlans["2802"]["location_groups"] == {"0": []}


def test_sparse_queries(runtime: Muninn) -> None:
    """Keep the VLAN, location, and role in their original columns."""
    command = "show mdns-sd query-db"
    text = _capture(command, "002").replace("120 602", "    602")
    text = text.replace("Default      none", "             Staff", 1).replace(
        "none", ""
    )
    clients = runtime.parse("iosxe", command, text)["ptr_names"][
        "_afpovertcp._tcp.local"
    ]
    assert clients["4c5d.3c1f.eb75"]["602"] == {"user_role": "Staff"}
    assert clients["4c5d.3c1f.eb75"]["603"] == {"ttl": 85, "location_id": "Default"}


def test_sparse_peer(runtime: Muninn) -> None:
    """Keep peers with missing times and record counts separate by port."""
    command = "show mdns-sd sdg service-peer summary"
    text = _capture(command).rstrip()
    extra = (
        text.splitlines()[-1].replace("10991", "10992").replace("0 Hrs 1  Mins", "-")
    )
    text = text.replace("NA", "  ").removesuffix("   0") + "\n" + extra
    peers = runtime.parse("iosxe", command, text)["service_peers"]["100.1.1.251"]
    assert peers["10991"] == {
        "cache_sync_sent": 0,
        "uptime_hours": 0,
        "uptime_minutes": 1,
    }
    assert peers["10992"] == {"cache_sync_sent": 0, "record_count": 0}


@pytest.mark.parametrize("wrap", [True, False])
def test_service_list_columns(runtime: Muninn, *, wrap: bool) -> None:
    """Handle a wrapped or full name and blank right-aligned columns."""
    command = "show mdns-sd service-list"
    name = "x" * 34
    text = _capture(command).replace(
        "default-mdns-out-service-list     ", name + ("\n" + " " * 34 if wrap else "")
    )
    text = text.replace("ALL", "   ", 1).replace(
        "ALL            default-mdns-location-filter", "ALL", 1
    )
    services = runtime.parse("iosxe", command, text)["service_lists"][name]["OUT"]
    assert services["apple-airprint"] == {
        "msg_type": "any",
        "location_filter": "default-mdns-location-filter",
    }
    assert services["apple-remote-login"] == {"msg_type": "any", "source": "ALL"}


def test_sparse_role_policy(runtime: Muninn) -> None:
    """A blank group ID does not consume the role."""
    command = "show mdns-sd service-policy association role"
    text = _capture(command).replace("4096", "    ")
    clients = runtime.parse("iosxe", command, text)["clients"]
    assert clients["0242.6601.0205"] == {
        "service_policy": "ISE_POLICY_1",
        "role": "Teacher",
    }


def test_blank_vlan_policy(runtime: Muninn) -> None:
    """Keep a VLAN with an empty policy column."""
    command = "show mdns-sd service-policy association vlan"
    text = _capture(command).replace("policy2", "")
    assert runtime.parse("iosxe", command, text)["vlans"]["1301"] == {}


def test_messages_without_rates(runtime: Muninn) -> None:
    """Keep message counts when the rate section is absent."""
    command = "show mdns-sd sp-sdg statistics"
    text = _capture(command)
    text = text[text.index("Messages received:") :].replace("15050", "NA")
    result = runtime.parse("iosxe", command, text)
    assert "query" not in result["messages_received"]
    assert result["messages_sent"]["cache_sync"] == 60


def test_ptr_heading_without_query_types(runtime: Muninn) -> None:
    """The PTR table is independent of the query type table."""
    command = "show mdns-sd statistics vlan 1101"
    text = _capture(command)
    text = text[: text.index("Query Type")] + text[text.index("PTR Name") :]
    stats = runtime.parse("iosxe", command, text)["interfaces"]["VLAN1101"]
    assert "query_types" not in stats and stats["ptr_names"] == {}


@pytest.mark.parametrize(
    ("suffix", "before", "after"),
    [
        ("query-db", "_afpovertcp._tcp.local", "--"),
        ("statistics cache all", "of type PTR", "of type -"),
        ("statistics vlan 1101", "ANY", "ANY:"),
        ("sp-sdg statistics", "15050", "15050,"),
        ("service-list", "C9300_48U_SP#", "garbage row with six bad words"),
    ],
)
def test_malformed_rows(runtime: Muninn, suffix: str, before: str, after: str) -> None:
    """Reject missing identifiers and malformed rows with plausible token counts."""
    command = f"show mdns-sd {suffix}"
    with pytest.raises(ParseError, match=after):
        runtime.parse("iosxe", command, _capture(command).replace(before, after, 1))


def test_spaced_timer_unit(runtime: Muninn) -> None:
    """A space before the short unit leaves the interval unchanged."""
    command = "show mdns-sd summary"
    text = _capture(command).replace("40sec", "40 sec")
    assert runtime.parse("iosxe", command, text)["service_receiver_purge_timer"] == {
        "seconds": 40
    }


@pytest.mark.parametrize(
    ("suffix", "row", "expected"),
    [
        ("service-policy association role", 2, {"clients": {"0242.6601.0205": {}}}),
        (
            "sdg service-peer summary",
            4,
            {"service_peers": {"100.1.1.251": {"10991": {}}}},
        ),
    ],
)
def test_only_identifier(
    runtime: Muninn, suffix: str, row: int, expected: dict
) -> None:
    """Keep identifiers when every following cell is blank."""
    command = f"show mdns-sd {suffix}"
    lines = _capture(command).splitlines()
    lines[row] = lines[row].split()[0]
    assert runtime.parse("iosxe", command, "\n".join(lines)) == expected
