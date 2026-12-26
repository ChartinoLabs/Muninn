"""Boundary cases for IOS-XE QFP feature reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_PREFIX = "show platform hardware qfp active feature "


def _capture(suffix: str, case: str = "001") -> str:
    folder = Path(__file__).parent / "iosxe" / (_PREFIX + suffix).replace(" ", "_")
    return next(folder.glob(f"{case}_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "ipsec spd all",
        "ipsec state",
        "l2bd datapath system",
        "nat data stats",
        "nat datapath gatein",
        "nat datapath edm",
        "nat datapath esp",
        "nat datapath map",
        "nat datapath pool",
        "nat datapath port",
        "nat datapath sess-dump",
        "nat datapath stats",
        "nat datapath time",
        "nat64 datapath statistics",
        "nat66 datapath prefix",
    ],
)
def test_unknown_row(runtime: Muninn, suffix: str) -> None:
    """Reject an unreadable row even after a complete record."""
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", _PREFIX + suffix, _capture(suffix) + "\nbroken row")


@pytest.mark.parametrize(
    "suffix",
    ["ipsec state", "nat datapath gatein", "nat datapath sess-dump", "nat data stats"],
)
def test_duplicate(runtime: Muninn, suffix: str) -> None:
    """Reject exact duplicates without treating repeated message types as unique."""
    raw = _capture(suffix).rstrip()
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", _PREFIX + suffix, raw + "\n" + raw.splitlines()[-1])


def test_gate_direction(runtime: Muninn) -> None:
    """Keep unfamiliar states, even without a source table, and exclude pipes."""
    raw = _capture("nat datapath gatein", "002")
    command = _PREFIX + "nat datapath gatein"
    raw = raw.replace("Gatekeeper on", "Gatekeeper down")
    assert runtime.parse("iosxe", command, raw) == {"gatekeeper": "down"}
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " | include Gatekeeper", raw)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _PREFIX + "nat datapath gateout", raw)


def test_session_scope(runtime: Muninn) -> None:
    """Allow the same session ID in a second VRF and omit missing counters."""
    command = _PREFIX + "nat datapath sess-dump"
    raw = _capture("nat datapath sess-dump")
    extra = (
        raw.splitlines()[0]
        .replace("vrf 0", "vrf 9")
        .replace("in_pkts 100", "in_pkts N/A")
    )
    vrfs = runtime.parse("iosxe", command, raw + "\n" + extra)["vrfs"]
    assert vrfs["0"]["0xa6a21d0"]["in_packets"] == 100
    assert "in_packets" not in vrfs["9"]["0xa6a21d0"]


def test_missing_continuation(runtime: Muninn) -> None:
    """A partial mapping must identify the incomplete record."""
    raw = _capture("nat datapath map").rsplit("Global Port", 1)[0]
    with pytest.raises(ParseError, match="mapping id 1"):
        runtime.parse("iosxe", _PREFIX + "nat datapath map", raw)


def test_partial_state(runtime: Muninn) -> None:
    """Keep the configured throughput even without message counters."""
    raw = _capture("ipsec state", "002").partition("Message counter:")[0]
    assert runtime.parse("iosxe", _PREFIX + "ipsec state", raw) == {
        "configured_throughput": "unlimited"
    }


def test_partial_banner(runtime: Muninn) -> None:
    """Omit missing load and clock values while keeping the interrupt load."""
    raw = _capture("ipsec spd all").replace("2%/0%", "N/A/0%")
    raw = raw.replace(raw.splitlines()[2], "No time source, --")
    result = runtime.parse("iosxe", _PREFIX + "ipsec spd all", raw)
    assert "time" not in result
    assert "five_seconds_percent" not in result["load"]
    assert result["load"]["five_seconds_interrupt_percent"] == 0


@pytest.mark.parametrize("column", [24, 41, 58])
def test_missing_message_count(runtime: Muninn, column: int) -> None:
    """Keep the other two counters under their original headings."""
    raw = _capture("ipsec state")
    row = raw.splitlines()[6]
    raw = raw.replace(row, row[:column] + " " + row[column + 1 :])
    messages = runtime.parse("iosxe", _PREFIX + "ipsec state", raw)["message_counters"]
    expected = {24: ("request", 1), 41: ("reply_ok", 1), 58: ("reply_error", 0)}
    del expected[column]
    assert messages["Initialize"][0] == dict(expected.values())


@pytest.mark.parametrize("wrap", [False, True])
def test_long_message_type(runtime: Muninn, *, wrap: bool) -> None:
    """Keep the request count separate from a full or wrapped type."""
    raw = _capture("ipsec state")
    row = raw.splitlines()[6]
    name = "InitializeSecurityAssociation" if wrap else "InitializeSecurityAsso"
    spacer = "\n" + " " * 24 if wrap else ""
    raw = raw.replace(row, "  " + name + spacer + row[24:41] + " " * 17 + row[58:])
    messages = runtime.parse("iosxe", _PREFIX + "ipsec state", raw)["message_counters"]
    assert messages[name] == [{"request": 1, "reply_error": 0}]


def test_extra_message_count(runtime: Muninn) -> None:
    """An extra count cannot become part of the type."""
    raw = _capture("ipsec state")
    row = raw.splitlines()[6]
    with pytest.raises(ParseError, match="Initialize"):
        runtime.parse("iosxe", _PREFIX + "ipsec state", raw.replace(row, row + " 42"))


def test_optional_map_source(runtime: Muninn) -> None:
    """The interface map can end after the global address and VRF."""
    raw = _capture("nat datapath map")
    raw = raw.replace(raw.splitlines()[5], "")
    result = runtime.parse("iosxe", _PREFIX + "nat datapath map", raw)
    entry = result["interface_maps"]["0x0"]["65529"]["0xdec942c0"]
    assert "src_type" not in entry
    assert entry["gaddr"] == "200.60.10.1"


@pytest.mark.parametrize("index, field", [(10, "max_ports_lo"), (11, "ports_free_hi")])
def test_partial_overload(runtime: Muninn, index: int, field: str) -> None:
    """Do not borrow missing usage or limits from the next address."""
    rows = _capture("nat datapath port").splitlines()
    rows.pop(index)
    result = runtime.parse("iosxe", _PREFIX + "nat datapath port", "\n".join(rows))
    addresses = result["if_overload"]["0"]
    assert field not in addresses["100.64.100.2"]["17"]
    assert field in addresses["176.16.100.88"]["6"]


@pytest.mark.parametrize(
    "name", ["inside_translations_\nwest", "\ninside_translations_west"]
)
def test_pool_header(runtime: Muninn, name: str) -> None:
    """Recover the wrapped name and use the protocol labels in the header."""
    raw = _capture("nat datapath pool").replace("xyz", name)
    raw = raw.replace("tcp 0 udp 0", "tcp 0 sctp 3")
    result = runtime.parse("iosxe", _PREFIX + "nat datapath pool", raw)
    pool = result["vrfs"]["0x0"]["4"]
    assert pool["pool_name"] == "inside_translations_west"
    assert pool["port_used"] == {"tcp": 0, "sctp": 3}


def test_missing_port(runtime: Muninn) -> None:
    """Preserve the port order around an unavailable value."""
    raw = _capture("nat datapath edm").replace("5060 1723", "N/A 1723")
    result = runtime.parse("iosxe", _PREFIX + "nat datapath edm", raw)
    assert result["alg_ports"]["TCP"][:2] == [2000, 1723]


def test_checksum_protocol(runtime: Muninn) -> None:
    """Key checksum counters by the reported protocol."""
    raw = _capture("nat64 datapath statistics").replace("udp csum", "icmp csum")
    result = runtime.parse("iosxe", _PREFIX + "nat64 datapath statistics", raw)
    assert result["generated_csum"] == {"tcp": 0, "icmp": 4005}


def test_missing_hash_fields(runtime: Muninn) -> None:
    """Keep prefix rows with unavailable hash information."""
    raw = _capture("nat66 datapath prefix").replace("0xe76da800", "--")
    raw = raw.replace("hash[1]", "hash[N/A]")
    result = runtime.parse("iosxe", _PREFIX + "nat66 datapath prefix", raw)
    assert "prefix_hasht" not in result
    assert "hash_index" not in result["vrfs"]["1"]["1"]
