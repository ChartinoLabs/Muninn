"""NX-OS BGP edge cases based on the CLI captures."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_NXOS = Path(__file__).parent / "nxos"


def _capture(command: str) -> str:
    folder = _NXOS / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show bgp vrf all all summary",
        "show bgp vrf default all neighbors",
        "show bgp vrf all ipv4 unicast neighbors 10.1.1.1 routes",
        "show bgp vrf VRF1 all neighbors 10.4.6.6 advertised-routes",
        "show bgp vrf default ipv6 unicast",
        "show bgp ipv6 unicast labels vrf all",
        "show bgp vrf all all dampening parameters",
        "show ip prefix-list",
        "show ip community-list",
    ],
)
def test_bad_row(runtime: Muninn, command: str) -> None:
    """A valid first row cannot hide a later malformed row."""
    text = _capture(command)
    if command.endswith("summary"):
        text = text.replace("15       25", "invalid row", 1)
    elif command.endswith("all neighbors"):
        text = text.replace("20    PEER-POLICY2", "invalid row")
    elif command.endswith("ipv6 unicast"):
        text += "\n*>einvalid row"
    else:
        text += "\ninvalid row"
    (candidate,) = runtime.registry.get_parser_candidates("nxos", command)
    with pytest.raises(ParseError, match="invalid row") as exc:
        candidate.parser_cls.parse(text)
    assert isinstance(exc.value.__cause__, ValueError)


def test_down_peer(runtime: Muninn) -> None:
    """Partial output retains a dotted AS and an unfamiliar down state."""
    text = _capture("show bgp vrf VRF1 all neighbors").partition("  Last read")[0]
    text = text.replace("AS 0", "AS 1.101").replace("Idle", "Waiting (Link down)")
    result = runtime.parse(
        "nxos", "show bgp vrf VRF1 ipv4 unicast neighbors 10.16.2.10", text
    )
    peer = result["vrfs"]["VRF1"]["10.16.2.10"]
    assert peer["remote_as"] == "1.101"
    assert peer["bgp_state"] == "Waiting"
    assert peer["state_reason"] == "Link down"
    assert "address_families" not in peer


def test_duplicate_sequence(runtime: Muninn) -> None:
    """A repeated sequence number must not overwrite a prefix rule."""
    command = "show ip prefix-list"
    text = _capture(command).replace("seq 10", "seq 5")
    with pytest.raises(ParseError, match="Duplicate 5"):
        runtime.parse("nxos", command, text)


@pytest.mark.parametrize("version", ["--", "  "])
def test_neighbor_placeholder(runtime: Muninn, version: str) -> None:
    """A missing table version does not shift the queue or uptime columns."""
    text = _capture("show bgp vrf all all summary")
    text = text.replace("15       25", f"15       {version}", 1)
    data = runtime.parse("nxos", "show bgp vrf all ipv4 unicast summary", text)
    family = data["vrfs"]["default"]["address_families"]["IPv4 Unicast"]
    peer = family["neighbors"]["10.186.0.2"]
    assert "tbl_ver" not in peer
    assert peer["up_down"] == "00:08:22"
    assert peer["state_pfxrcd"] == "3"


@pytest.mark.parametrize(
    ("command", "anchor"),
    [
        ("show ip bgp summary", "Neighbor "),
        ("show bgp vrf all all neighbors", "  Last read"),
        ("show ip bgp", "   Network"),
    ],
)
def test_released_output(runtime: Muninn, command: str, anchor: str) -> None:
    """An unfamiliar informational line must not break a released parser."""
    text = _capture(command)
    extra = text.replace(anchor, "  Additional information\n" + anchor, 1)
    assert runtime.parse("nxos", command, extra) == runtime.parse("nxos", command, text)


def test_partial_summary(runtime: Muninn) -> None:
    """A blank state leaves the last reported uptime intact."""
    command = "show bgp vrf all all summary"
    text = _capture(command).replace("00:08:22 3", "never").replace("is 25", "is --")
    family = runtime.parse("nxos", command, text)["vrfs"]["default"][
        "address_families"
    ]["IPv4 Unicast"]
    peer = family["neighbors"]["10.186.0.2"]
    assert peer["up_down"] == "never"
    assert "state_pfxrcd" not in peer and "table_version" not in family


def test_peer_counters(runtime: Muninn) -> None:
    """Partial counters preserve the other half of a message pair."""
    command = "show bgp vrf VRF1 all neighbors"
    text = (
        _capture(command)
        .replace("index 1", "index --")
        .replace("Received 0", "Received N/A")
    )
    text = text.replace(
        "Opens:                         0", "Opens:                         -"
    )
    peer = runtime.parse("nxos", command, text)["vrfs"]["VRF1"]["10.16.2.10"]
    assert "peer_index" not in peer and "msgs_rcvd" not in peer
    assert "opens_sent" not in peer["message_stats"]
    assert peer["message_stats"]["opens_rcvd"] == 0
    assert peer["hold_time"] == 180 and peer["remote_as"] == 0


def test_repeated_peer_routes(runtime: Muninn) -> None:
    """Keep heading-only families and scope a repeated peer to each VRF."""
    command = "show bgp vrf VRF1 all neighbors 10.4.6.6 advertised-routes"
    text = _capture(command)
    second = text.replace("VRF1", "VRF2").replace("648438", "1")
    vrfs = runtime.parse("nxos", command, text + "\n" + second)["vrfs"]
    for name, version in (("VRF1", 648438), ("VRF2", 1)):
        families = vrfs[name]["neighbors"]["10.4.6.6"]["address_families"]
        assert families["IPv4 Unicast"]["table_version"] == version
        assert families["IPv4 Multicast"] == {}
        assert families["IPv6 Unicast"]["routes"] == {}


def test_path_placeholders(runtime: Muninn) -> None:
    """A missing weight leaves the local preference in place."""
    command = "show bgp vrf all ipv4 unicast neighbors 10.2.56.11 routes"
    text = _capture(command).replace("32768 i", "   -- -", 1)
    peer = runtime.parse("nxos", command, text)["neighbors"]["10.2.56.11"]
    paths = peer["address_families"]["IPv4 Unicast"]["routes"]["10.10.0.1/32"]["paths"]
    assert paths[0]["locprf"] == 100
    assert "weight" not in paths[0] and "origin" not in paths[0]


def test_missing_label(runtime: Muninn) -> None:
    """A path without labels does not absorb the next path."""
    command = "show bgp ipv4 unicast labels"
    text = _capture(command).replace("nolabel/nolabel", "", 1).replace("is 7", "is --")
    family = runtime.parse("nxos", command, text)["vrfs"]["default"][
        "address_families"
    ]["IPv4 Unicast"]
    first, second = family["routes"]["10.36.210.0/24"]["paths"]
    assert "table_version" not in family and "out_label" not in first
    assert second["out_label"] == "nolabel"


def test_dampening_placeholder(runtime: Muninn) -> None:
    """An absent penalty does not hide the following setting."""
    command = "show bgp vrf all all dampening parameters"
    text = _capture(command).replace("20000", "--")
    family = runtime.parse("nxos", command, text)["vrfs"]["VRF1"]["address_families"][
        "IPv4 Unicast"
    ]
    assert "suppress_penalty" not in family and family["reuse_penalty"] == 10000


def test_prefix_placeholders(runtime: Muninn) -> None:
    """Omit both missing counts and missing bounds."""
    command = "show ip prefix-list"
    text = (
        _capture(command).replace("6 entries", "-- entries").replace("ge 16", "ge N/A")
    )
    rules = runtime.parse("nxos", command, text)["address_families"]["ip"]["test"]
    assert "entry_count" not in rules
    assert "ge" not in rules["entries"]["25"] and rules["entries"]["25"]["le"] == 24


def test_community_placeholder(runtime: Muninn) -> None:
    """A placeholder does not identify a community."""
    command = "show ip community-list"
    text = _capture(command).replace("deny internet", "deny --")
    rules = runtime.parse("nxos", command, text)["community_lists"]["ROUTES_CL2"]
    assert rules["entries"]["5"] == {"action": "deny"}


@pytest.mark.parametrize(
    "command", ["show ipv6 prefix-list", "show bgp link-state labels"]
)
def test_unverified_form(runtime: Muninn, command: str) -> None:
    """Only captured forms are registered."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("nxos", command)


def test_wrapped_blank_counter(runtime: Muninn) -> None:
    """The counter line keeps its column offsets after a wrapped AS."""
    command = "show bgp vrf all all summary"
    text = (_NXOS / "show_bgp_vrf_all_all_summary/004_wrapped/input.txt").read_text()
    text = text.replace("47436    96073", "47436         ", 1)
    family = runtime.parse("nxos", command, text)["vrfs"]["hgtref"]["address_families"][
        "IPv4 Unicast"
    ]
    peer = family["neighbors"]["10.167.70.123"]
    assert "tbl_ver" not in peer and peer["state_pfxrcd"] == "2"
