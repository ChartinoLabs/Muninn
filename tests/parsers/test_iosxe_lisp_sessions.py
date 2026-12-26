"""IOS-XE LISP sessions edge cases using edited CLI captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str, number: str = "001") -> str:
    name = command.replace(" ", "_").replace("*", "all")
    directory = _ROOT / name.replace("/", "_")
    if not directory.exists():
        directory = _ROOT / name.replace("/", "-")
    return next(directory.glob(f"{number}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show lisp all redundancy",
        "show lisp remote-locator-set ipv4",
        "show lisp service ipv6",
        "show lisp service ipv4 statistics",
        "show lisp all service ethernet summary",
        "show lisp session redundancy",
        "show lisp all session 44.44.44.44",
        "show lisp vrf default session capability",
        "show lisp vrf default session capability 66.66.66.66",
        "show lisp site",
        "show lisp site detail",
        "show lisp site summary",
        "show lisp vrf VN_1",
        "show platform software fed active ifm interfaces virtualportgroup",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """Report the line even when valid data precedes it."""
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("iosxe", command, _capture(command) + "\n  damaged row")


def test_down_session(runtime: Muninn) -> None:
    """Accept a down peer with no RTT, counters, or user table."""
    output = _capture("show lisp all session 44.44.44.44")
    output = output.partition("Session RTT:")[0].replace("Up (16:23:31)", "Down")
    result = runtime.parse("iosxe", "show lisp all session 44.44.44.44", output)
    assert result["routers"]["0"]["44.44.44.44:4342"] == {
        "local_address": "11.11.11.11:55239",
        "session_type": "Active",
        "session_state": "Down",
    }


def test_session_ports(runtime: Muninn) -> None:
    """Retain distinct ports and identify malformed peer rows."""
    output = _capture("show lisp session all").replace("Up ", "Idle ")
    command = "show lisp vrf default session all"
    peers = runtime.parse("iosxe", command, output)["vrfs"]["default"]["peers"]
    assert peers["203.203.203.203:42424"]["state"] == "Idle"
    assert peers["203.203.203.203:4342"]["rtt_ms"] == 0
    with pytest.raises(ParseError, match="201.201.201.201:22400"):
        runtime.parse("iosxe", command, output.replace("14/16", "bad"))


def test_missing_checkpoint_count(runtime: Muninn) -> None:
    """A slash inside N/A must not shift the remaining counters."""
    command = "show lisp session redundancy"
    output = _capture(command).replace("5/2/3", "5/N/A/3")
    assert runtime.parse("iosxe", command, output)["passive_sessions"] == {
        "synced": 5,
        "pending_checkpoint": 3,
    }


def test_site_markers(runtime: Muninn) -> None:
    """Decode both legend markers on a wrapped registration."""
    output = _capture("show lisp site").replace("yes#", "yes*#")
    data = runtime.parse("iosxe", "show lisp site eid-table vrf red", output)
    entry = data["instances"]["4100"]["sites"]["Shire"]["2001:192:168:1::/64"]
    assert entry["up"] == "yes"
    assert entry["reliable_transport"] and entry["locators_down_or_unreachable"]


def test_continuation_with_missing_endpoint(runtime: Muninn) -> None:
    """A two-word empty cell on a continuation belongs to the preceding site."""
    command = "show lisp site"
    output = _capture(command).replace("--", "not set")
    sites = runtime.parse("iosxe", command, output)["instances"]
    assert sites["4100"]["sites"]["Shire"]["192.168.1.0/24"] == {
        "last_register": "never",
        "up": "no",
    }


def test_released_session_compatibility(runtime: Muninn) -> None:
    """The original command accepts extra text, repeated reports, and state words."""
    command = "show lisp session"
    output = _capture(command).replace("Up ", "Unknown ")
    expected = runtime.parse("iosxe", command, output)
    assert expected["vrfs"]["default"]["peers"]["10.16.2.2"]["state"] == "Unknown"
    assert (
        runtime.parse("iosxe", command, output + "\nStatus update\n" + output)
        == expected
    )


def test_sparse_session(runtime: Muninn) -> None:
    """Keep RTT and users in their own columns, even for wrapped peers."""
    command = "show lisp session all"
    output = _capture(command).replace("    4      125", "           125", 1)
    output = output.replace("    3      125", "    3")
    address = "2001:db8:1234:1234:1234:1234::1.4342"
    output = output.replace("203.203.203.203:4342", address + "\n")
    peers = runtime.parse("iosxe", command, output)["vrfs"]["default"]["peers"]
    assert "users" not in peers["201.201.201.201:22400"]
    assert peers["201.201.201.201:22400"]["rtt_ms"] == 125
    assert "rtt_ms" not in peers["203.203.203.203:42424"]
    assert peers[address]["rtt_ms"] == 0


def test_session_user_columns(runtime: Muninn) -> None:
    """A long user type can wrap before the ID and have no state."""
    command = "show lisp all session 44.44.44.44"
    name = "Reliable Registration Subscriber"
    output = _capture(command).replace("Pubsub subscriber", name + "\n", 1)
    output = output.replace("4/0      Off", "4/0", 1)
    peer = runtime.parse("iosxe", command, output)["routers"]["0"]["44.44.44.44:4342"]
    assert peer["users"]["0"]["101"]["MAC"][name] == {"inbound": 4, "outbound": 0}
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", command, output.replace(name, name + " broken\ninvalid"))


def test_capability_columns(runtime: Muninn) -> None:
    """Keep split IPv6 peers and distinguish a blank transmit mask."""
    command = "show lisp vrf default session capability"
    address = "2001:db8:1234:1234:1234:1234::1.4342"
    output = _capture(command).replace("0x1FF", "     ", 1)
    output = output.replace("66.66.66.66:4342", address + "\n")
    peers = runtime.parse("iosxe", command, output)["peers"]
    assert peers[address]["tx_flags"] == "0x1FF"
    assert peers["44.44.44.44:4342"] == {
        "rx_flags": "0x1FF",
        "rx_count": 1,
        "err_count": 0,
    }
    with pytest.raises(ParseError, match="bad-peer"):
        runtime.parse("iosxe", command, output.replace(address, "bad-peer"))


def test_capability_alignment(runtime: Muninn) -> None:
    """Only names aligned with the reported mask belong to that direction."""
    command = "show lisp vrf default session capability 66.66.66.66"
    output = _capture(command).replace("0x000001FF", "not set", 1)
    peer = runtime.parse("iosxe", command, output)["peers"]["66.66.66.66:4342"]
    assert "flags" not in peer["capability_sent"]
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", command, output.replace("SGT", "SGT\n  broken row"))


def test_empty_topology_fields(runtime: Muninn) -> None:
    """Preserve the other counters when lock count and VRF users are absent."""
    command = "show lisp vrf VN_1"
    output = _capture(command).replace("users  EID", "users")
    output = output.replace("lock count 4", "lock count not set")
    vrf = runtime.parse("iosxe", command, output)["vrfs"]["VN_1"]
    assert "users" not in vrf
    assert vrf["topologies"]["IPv4"]["instances"]["4105"]["EID"] == {
        "top_id": 0,
        "rib_watch_count": 0,
    }


def test_wrapped_remote_locator(runtime: Muninn) -> None:
    """An empty ETR must not consume the SI and ID."""
    command = "show lisp remote-locator-set ipv4"
    output = _capture(command).replace("10.0.1.2", "2001:db8:1111::1\n")
    output = output.replace("Service SS/1", "        SS/1")
    locators = runtime.parse("iosxe", command, output)["locator_sets"]
    entry = locators["default-etr-locator-set-ipv4"]["4098"]["2001:db8:1111::1"]
    assert "etr" not in entry and entry["si"] == "SS" and entry["id"] == 1


def test_site_alignment(runtime: Muninn) -> None:
    """A new site with an empty endpoint must not inherit the previous name."""
    command = "show lisp site"
    output = _capture(command).replace("Shire          ", "A" * 15)
    output = output.replace(
        "               never     no     --", "Other          never     no       "
    )
    sites = runtime.parse("iosxe", command, output)["instances"]
    assert "A" * 15 in sites["4100"]["sites"]
    assert sites["4100"]["sites"]["Other"]["192.168.1.0/24"] == {
        "last_register": "never",
        "up": "no",
    }


def test_sparse_site_summary(runtime: Muninn) -> None:
    """Keep the family counters aligned and use the banner when limits are absent."""
    command = "show lisp all site summary"
    output = _capture(command).replace("Shire", "Site-With-A-Very-Long-Name\n     ")
    output = "\n".join(
        row for row in output.splitlines() if not row.startswith("Site-registration")
    )
    result = runtime.parse("iosxe", command, output)["routers"]["0"]
    assert result["sites"]["Site-With-A-Very-Long-Name"]["IPv4"]["registered"] == 2
    command = "show lisp site summary"
    output = _capture(command).replace(" 4          2", "            2", 1)
    sites = runtime.parse("iosxe", command, output)["routers"]["0"]["sites"]
    assert sites["Shire"]["IPv4"] == {"registered": 2, "inconsistent": 0}


def test_sparse_etr_locator(runtime: Muninn) -> None:
    """A blank preference or scope must not displace the locator state."""
    command = "show lisp site detail"
    output = _capture(command).replace(
        "11.11.11.11  yes", "2001:db8:1111::1\n                  yes"
    )
    output = output.replace("IPv4 none", "")
    site = runtime.parse("iosxe", command, output)["sites"]["Shire"]
    prefix = site["requested_eid_prefixes"]["4100"]["192.168.1.71/32"]
    entry = prefix["registrations"]["11.11.11.11:65042"]["locators"]["2001:db8:1111::1"]
    assert entry == {"local": "yes", "state": "up", "priority": 10, "weight": 10}
    runtime.parse("iosxe", command, _capture(command).replace("10/10", "     "))


def test_service_summary_columns(runtime: Muninn) -> None:
    """Keep DB markers, blank columns, and both long VRF names."""
    command = "show lisp all service ipv4 summary"
    output = _capture(command).replace("red                   ", "R" * 22)
    output = output.replace(
        "blue                  ", "B" * 30 + "\n                      "
    )
    output = output.replace("     1      0", "    1@      0").replace("ITR-ETR", "")
    vrfs = runtime.parse("iosxe", command, output)["routers"]["0"]["vrfs"]
    assert vrfs["R" * 22]["LISP0.101"]["rloc_check_pending"]
    assert "role" not in vrfs["B" * 30]["LISP0.102"]
    output = _capture(command).replace("     1      0", "    1*       ")
    entry = runtime.parse("iosxe", command, output)["routers"]["0"]["vrfs"]["red"][
        "LISP0.101"
    ]
    assert entry["rloc_consistency_problem"] and "db_no_route" not in entry


def test_fed_columns(runtime: Muninn) -> None:
    """Retain an interface with a blank state or IF_ID."""
    command = "show platform software fed active ifm interfaces virtualportgroup"
    output = _capture(command).replace("0x000000bf", "          ")
    interfaces = runtime.parse("iosxe", command, output)["interfaces"]
    assert interfaces["VirtualPortGroup1"] == {"state": "READY"}
    name = "FourHundredGigabitEthernet1/0/1234"
    for separator in ("", "\n"):
        output = _capture(command).replace(
            "VirtualPortGroup1                 ", name + separator
        )
        interfaces = runtime.parse("iosxe", command, output.replace("READY", ""))[
            "interfaces"
        ]
        assert interfaces[name] == {"if_id": "0x000000bf"}


@pytest.mark.parametrize("suffix", ["site detail", "remote-locator-set ipv4"])
def test_single_router_forms(runtime: Muninn, suffix: str) -> None:
    """These reports have no captured all-router form."""
    output = _capture("show lisp " + suffix)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", "show lisp all " + suffix, output)


@pytest.mark.parametrize(
    ("command", "heading"),
    [
        ("show lisp remote-locator-set ipv4", "Information"),
        ("show lisp all service named-services", "Output for router lisp 0"),
        ("show platform software fed switch active ifm interfaces lisp", "State"),
    ],
)
def test_damaged_heading(runtime: Muninn, command: str, heading: str) -> None:
    """Include the offending line when it interrupts the table heading."""
    output = _capture(command).replace(heading, heading + "\ndamaged row", 1)
    with pytest.raises(ParseError, match="damaged row"):
        runtime.parse("iosxe", command, output)


def test_missing_verify_value(runtime: Muninn) -> None:
    """An empty verify field must not change the mapping data setting."""
    command = "show lisp service ipv4"
    output = _capture(command).replace("verify disabled", "verify ")
    router = runtime.parse("iosxe", command, output)["routers"]["0"]
    assert router["etr_accept_mapping_data"] == "disabled"
    assert "etr_verify" not in router


@pytest.mark.parametrize(
    ("suffix", "label"),
    [
        ("service ipv4", "Router-lisp ID:                           0"),
        ("service ipv4 summary", "Router-lisp ID:   0"),
        ("site summary", "for router lisp 0"),
    ],
)
def test_adjacent_router_reports(runtime: Muninn, suffix: str, label: str) -> None:
    """Use the printed router ID even when the reports lack dividers."""
    command = "show lisp " + suffix
    output = _capture(command).split(command + "\n")[-1]
    second = output.replace(label, label[:-1] + "1")
    routers = runtime.parse("iosxe", command, output + "\n" + second)["routers"]
    assert routers["0"] == routers["1"]
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\n" + output)
