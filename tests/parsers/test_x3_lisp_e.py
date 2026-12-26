"""Edge cases for IOS-XE LISP instance reports."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn

_BASE = Path(__file__).parent / "iosxe"


def _capture(suffix: str, case: str, iid: str = "4100") -> str:
    directory = f"show_lisp_instance-id_{iid}_" + suffix.replace(" ", "_")
    return (_BASE / directory / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("suffix", "case"),
    [
        ("ipv4 server subscription", "001_registrations"),
        ("ipv4 subscriber", "002_affinity"),
        ("ipv6 publisher", "002_no_type"),
        ("ipv6 map-cache", "001_locators"),
        ("ipv6 forwarding eid remote", "001_counters"),
        ("ipv6 publication detail", "002_merged"),
        ("ipv6 server", "001_registrations"),
    ],
)
def test_unreadable_row(runtime: Muninn, suffix: str, case: str) -> None:
    """Report a broken row even after valid entries."""
    text = _capture(suffix, case) + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", f"show lisp instance-id 4100 {suffix}", text)


def test_duplicate_merged_source(runtime: Muninn) -> None:
    """A repeated locator is valid only for a different source address."""
    text = _capture("ipv6 publication detail", "002_merged")
    text += "\n" + text.rstrip().splitlines()[-1]
    with pytest.raises(ParseError, match="Duplicate entry.*100.99.99.99"):
        runtime.parse(
            "iosxe", "show lisp 0 instance-id 4100 ipv6 publication detail", text
        )


def test_down_publisher(runtime: Muninn) -> None:
    """A down publisher can omit its locator table."""
    text = _capture("ipv6 publication detail", "001_prefixes")
    text = text.split("Locator ")[0].replace("entry-state complete", "entry-state down")
    data = runtime.parse(
        "iosxe",
        "show lisp eid-table vrf red ipv6 publication 2001:192:168:1::71/128",
        text,
    )
    entry = data["routers"]["0"]["4100"]["red"]["2001:192:168:1::71/128"]
    peer = entry["publishers"]["100.100.100.100:4342"]
    assert peer["entry_state"] == "down"
    assert "locators" not in peer


def test_subscription_count_placeholder(runtime: Muninn) -> None:
    """A missing subscriber count leaves the other fields intact."""
    text = _capture("ipv4 server subscription", "001_registrations")
    text = text.rstrip()[:-1] + "N/A"
    data = runtime.parse(
        "iosxe", "show lisp eid-table red ipv4 server subscription", text
    )
    entry = data["routers"]["0"]["4100"]["prefixes"]["182.168.0.0/16"]
    assert entry["last_update"] == "never"
    assert "subscribers" not in entry


@pytest.mark.parametrize("blank", ["Down", "L", "Off"])
def test_sparse_publisher(runtime: Muninn, blank: str) -> None:
    """A blank cell must not consume a word from the state."""
    text = _capture("ipv6 publisher", "001_type")
    text = (
        text.replace(" " + blank + " ", " " * (len(blank) + 2), 1)
        if blank != "Off"
        else text.replace("Off", "")
    )
    data = runtime.parse("iosxe", "show lisp instance-id 4100 ipv6 publisher", text)
    fields = {
        "state": "ETR Map-Server not found",
        "session": "Down",
        "type": "L",
        "pubsub_state": "Off",
    }
    assert data["publishers"]["23.23.23.23"] == {
        k: v for k, v in fields.items() if v != blank
    }


def test_wrapped_site(runtime: Muninn) -> None:
    """A long site name and a missing peer leave the IID and flags intact."""
    text = _capture("ipv6 server", "001_registrations")
    text = (
        text.replace("Shire", "South-Campus-Building-A\n     ")
        .replace("--", "  ")
        .replace("yes#", "new*#")
    )
    data = runtime.parse("iosxe", "show lisp instance-id 4100 ipv6 server", text)
    site = data["instances"]["4100"]["South-Campus-Building-A"]
    assert site["2001:192:168:1::/64"] == {"last_register": "never", "up": "no"}
    assert site["2001:192:168:1::71/128"]["locators_down_or_unreachable"]


def test_sparse_locator_before_map_servers(runtime: Muninn) -> None:
    """Use locator offsets until the map server heading."""
    text = _capture("ipv6 database config-propagation", "001_servers", "5000")
    text = text.replace("auto-disc ", " " * 10).replace("no-route 0", "no-route N/A")
    data = runtime.parse(
        "iosxe", "show lisp instance-id 5000 ipv6 database config-propagation", text
    )
    table = data["routers"]["0"]["5000"]["internet"]["IPv6"]
    assert "no_route" not in table
    peer = table["prefixes"]["2001:88:88:1::/64"]["locators"]["100.99.99.99"]
    assert "source" not in peer
    assert peer["state"] == ["site-other", "report-reachable"]


def test_import_tables(runtime: Muninn) -> None:
    """The same prefix can appear in two EID tables."""
    text = _capture("ipv6 route-import map-cache", "001_static", "4099")
    body = text.split("\n", 1)[1]
    text += "\n" + body.replace("vrf red", "vrf blue").replace("limit 5000", "limit --")
    data = runtime.parse(
        "iosxe", "show lisp instance-id 4099 ipv6 route-import map-cache", text
    )
    tables = data["instances"]["4099"]["address_families"]["IPv6"]
    assert tables["red"]["prefixes"] == tables["blue"]["prefixes"]
    assert "limit" not in tables["blue"]


def test_repeated_headers(runtime: Muninn) -> None:
    """Independent instance headers do not need an intervening banner."""
    text = _capture("ipv4 smr", "001_producers")
    text += "\n" + text.replace("4100", "4101").replace("Entries: 3", "Entries: --")
    data = runtime.parse("iosxe", "show lisp instance-id * ipv4 smr", text)
    instances = data["routers"]["0"]
    assert instances["4100"]["red"]["prefixes"] == instances["4101"]["red"]["prefixes"]
    assert "entries" not in instances["4101"]["red"]


def test_optional_probe_rtt(runtime: Muninn) -> None:
    """A probe can lack an RTT and a weight can be unavailable."""
    text = _capture("ipv6 map-cache prefix", "001_probe")
    text = text.replace("00:34:10 (rtt 2ms)", "never").replace("10/10", "10/N/A")
    data = runtime.parse(
        "iosxe",
        "show lisp instance-id 4100 ipv6 map-cache 2001:194:168:1::72/128",
        text,
    )
    table = data["routers"]["0"]["4100"]["red"]["IPv6"]
    locator = table["prefixes"]["2001:194:168:1::72/128"]["locators"]["22.22.22.22"]
    assert locator["last_rloc_probe_sent"] == "never"
    assert locator["priority"] == 10
    assert "weight" not in locator and "rtt_ms" not in locator


def test_missing_packet_bytes(runtime: Muninn) -> None:
    """The slash in N/A is part of the bytes placeholder."""
    text = _capture("ipv6 forwarding eid remote", "001_counters").replace(
        "0/0", "7/N/A"
    )
    data = runtime.parse(
        "iosxe", "show lisp instance-id 4100 ipv6 forwarding eid remote", text
    )
    assert data["prefixes"]["::/0"]["packets"] == 7
    assert "bytes" not in data["prefixes"]["::/0"]


def test_empty_cache(runtime: Muninn) -> None:
    """An explicit zero needs no prefix block."""
    text = _capture("ipv6 map-cache", "001_locators").splitlines()[0]
    data = runtime.parse(
        "iosxe",
        "show lisp instance-id 4100 ipv6 map-cache",
        text.replace("1 entries", "0 entries"),
    )
    assert data["routers"]["0"]["4100"]["red"]["IPv6"] == {"entries": 0, "prefixes": {}}


@pytest.mark.parametrize("bad", ["===", "bad.bad  IID"])
def test_invalid_subscriber(runtime: Muninn, bad: str) -> None:
    """Reject stray dividers and malformed addresses."""
    text = _capture("ipv4 subscriber", "001_endpoints")
    with pytest.raises(ParseError, match=bad.split()[0]):
        runtime.parse(
            "iosxe", "show lisp instance-id 4100 ipv4 subscriber", text + "\n" + bad
        )


def test_repeated_probe_heading(runtime: Muninn) -> None:
    """The second probing heading is malformed even with no fields."""
    text = _capture("ipv6 map-cache prefix", "001_probe")
    heading = "RLOC-probing loc-status algorithm:"
    with pytest.raises(ParseError, match=heading):
        runtime.parse(
            "iosxe",
            "show lisp instance-id 4100 ipv6 map-cache 2001:194:168:1::72/128",
            text.replace(heading, heading + "\n" + heading),
        )


def test_publication_alias_echo(runtime: Muninn) -> None:
    """Strip the abbreviated echo and keep the same publication details."""
    text = _capture("ipv6 publication prefix", "001_wrapped")
    cmd = (
        "show lis locator-table default instance-id 4100 "
        "ipv6 publication 2001:192:168:1::71/128"
    )
    expected = runtime.parse("iosxe", cmd.replace("lis ", "lisp "), text)
    assert runtime.parse("iosxe", cmd, f"R1#{cmd}\r\n{text}\r\nR1#") == expected


@pytest.mark.parametrize(
    "cmd",
    [
        "show lispp eid-table red ipv6 publication 2001:db8::/64",
        "show lisp all instance-id 4100 ipv6 publisher",
        "show lisp instance-id 4100 ipv6 publisher |",
    ],
)
def test_unsupported_selectors(runtime: Muninn, cmd: str) -> None:
    """An unsupported spelling or selector should not claim a parser."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", cmd, _capture("ipv6 publisher", "001_type"))


@pytest.mark.parametrize("suffix", ["ipv4 subscriber", "ipv6 route-import map-cache"])
def test_bad_row_after_notice(runtime: Muninn, suffix: str) -> None:
    """Report the bad line after a valid disabled-table notice."""
    directory = "show_lisp_all_instance-id_all_" + suffix.replace(" ", "_")
    text = next((_BASE / directory).glob("*/input.txt")).read_text()
    text = text.split("not enabled for")[0] + "not enabled for IPv6.\nbad row"
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", f"show lisp all instance-id * {suffix}", text)
