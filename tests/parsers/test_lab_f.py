"""NX-OS routing table edge cases using Nexus 9300v output."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError
from muninn.runtime import Muninn

_NXOS = Path(__file__).parent / "nxos"
_EVPN = "show bgp l2vpn evpn summary"
_ASBR = "show ip ospf database asbr-summary"


def _capture(command: str) -> str:
    return next((_NXOS / command.replace(" ", "_")).glob("001_*/input.txt")).read_text()


def test_evpn_matches_by_address(runtime: Muninn) -> None:
    """The peers can occur in different orders in the two tables."""
    lines = _capture(_EVPN).splitlines()
    lines[-2:] = [lines[-1], "  Additional information", lines[-2]]
    data = runtime.parse("nxos", _EVPN, "\n".join(lines))
    assert data == runtime.parse("nxos", _EVPN, _capture(_EVPN))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("I 65000 0", "I 65000 bad"),
        ("I 65000 0", "I 65000"),
        ("I 65000", "I 65001"),
        ("10.255.1.1      I", "10.255.1.5      I"),
        ("10.255.1.1      I", "10.99.2.99      I"),
        ("Type-12", "Type-2"),
        ("Type-1 ", "Type-X "),
    ],
)
def test_bad_route_type_table(runtime: Muninn, old: str, new: str) -> None:
    """A bad count or ambiguous join must identify the offending row."""
    text = _capture(_EVPN).replace(old, new)
    with pytest.raises(ParseError) as error:
        runtime.parse("nxos", _EVPN, text)
    assert new in str(error.value)


def test_asbr_spelling(runtime: Muninn) -> None:
    """Keep accepting the shorter ASB heading."""
    text = _capture(_ASBR)
    assert runtime.parse("nxos", _ASBR, text.replace("ASBR", "ASB")) == runtime.parse(
        "nxos", _ASBR, text
    )


@pytest.mark.parametrize("duplicate", [True, False])
def test_invalid_lsa(runtime: Muninn, duplicate: bool) -> None:
    """A repeated or damaged LSA must not disappear from its area."""
    text = _capture(_ASBR)
    row = text.splitlines()[-1]
    if not duplicate:
        row = row.replace("0xe732", "invalid")
    with pytest.raises(ParseError) as error:
        runtime.parse("nxos", _ASBR, text + "\n" + row)
    assert row.strip() in str(error.value)


def test_wrapped_neighbor_noise(runtime: Muninn) -> None:
    """Unrelated lines between the AS and counters do not end a wrapped row."""
    command = "show ip bgp summary"
    text = _capture(command)
    extra = text.replace("65010\n", "65010\nAdditional information\n")
    assert runtime.parse("nxos", command, extra) == runtime.parse("nxos", command, text)


def test_padded_interface_and_addresses(runtime: Muninn) -> None:
    """A padded interface row must own its link-local address."""
    command = "show ipv6 interface brief vrf RED"
    text = _capture(command)
    padded = text.replace("up/up/up", "up/up/up   \nUpdated on 1/1/2027")
    assert runtime.parse("nxos", command, padded) == runtime.parse(
        "nxos", command, text
    )


def test_evpn_blank_counts(runtime: Muninn) -> None:
    """Blank counts leave later columns under their printed route types."""
    text = _capture(_EVPN).replace("0          1          1", "0                     1")
    text = text.replace("I 65000", "       ")
    data = runtime.parse("nxos", _EVPN, text.rstrip()[:-1])
    family = data["vrfs"]["default"]["address_families"]["L2VPN EVPN"]
    peer = family["neighbors"]["10.255.1.1"]
    assert "neighbor_type" not in peer and peer["remote_as"] == "65000"
    counts = peer["route_types"]
    assert "Type-2" not in counts and "Type-12" not in counts
    assert counts["Type-3"] == 1 and counts["Type-8"] == 0


def test_evpn_wrapped_peer(runtime: Muninn) -> None:
    """Join an address on its own line in both tables to a dotted AS."""
    addr = "2001:db8:1234:5678::1"
    text = _capture(_EVPN).replace("65000", "1.101")
    text = text.replace("10.255.1.1      ", f"{addr}\n                ")
    data = runtime.parse("nxos", _EVPN, text)
    family = data["vrfs"]["default"]["address_families"]["L2VPN EVPN"]
    peer = family["neighbors"][addr]
    assert peer["remote_as"] == "1.101" and peer["route_types"]["Type-3"] == 1


def test_summary_without_table_counters(runtime: Muninn) -> None:
    """Optional table counters can be absent while peers remain."""
    lines = _capture(_EVPN).splitlines()
    del lines[2]
    data = runtime.parse("nxos", _EVPN, "\n".join(lines))
    family = data["vrfs"]["default"]["address_families"]["L2VPN EVPN"]
    assert "table_version" not in family
    assert family["neighbors"]["10.99.2.99"]["state_pfxrcd"] == "Idle"


def test_peer_without_timer_or_state(runtime: Muninn) -> None:
    """A short session row keeps its counters and EVPN data."""
    text = _capture(_EVPN).replace("Neighbor ", "  Neighbor ")
    text = text.replace("00:02:15 Idle", "")
    data = runtime.parse("nxos", _EVPN, text)
    family = data["vrfs"]["default"]["address_families"]["L2VPN EVPN"]
    peer = family["neighbors"]["10.99.2.99"]
    assert "state_pfxrcd" not in peer and "up_down" not in peer
    assert peer["out_queue"] == peer["route_types"]["Type-1"] == 0


def test_damaged_evpn_peer(runtime: Muninn) -> None:
    """A damaged row with a recognizable neighbor must not disappear."""
    lines = _capture(_EVPN).splitlines()
    lines[-1] = lines[-1].split()[0] + "      invalid row"
    with pytest.raises(ParseError, match="invalid row"):
        runtime.parse("nxos", _EVPN, "\n".join(lines))


def test_indented_peer_after_notice(runtime: Muninn) -> None:
    """An address in an informational line must not start a peer."""
    text = _capture(_EVPN)
    edited = text.replace(
        "10.255.1.1      4", "10.0.0.1 reported a change\n  10.255.1.1      4"
    )
    assert runtime.parse("nxos", _EVPN, edited) == runtime.parse("nxos", _EVPN, text)


def test_external_optional_tag(runtime: Muninn) -> None:
    """Distinguish a missing tag, a zero tag, and an explicitly empty table."""
    command = "show ip ospf database external"
    text = _capture(command).replace("0xe499    0", "0xe499    --")
    table = runtime.parse("nxos", command, text)["external"]
    assert "tag" not in table["192.168.201.0"]["10.255.1.1"]
    assert table["192.168.202.0"]["10.255.1.1"]["tag"] == 0
    assert (
        runtime.parse("nxos", command, text.partition("192.168.201.0")[0])["external"]
        == {}
    )


def test_distinct_ospf_headers(runtime: Muninn) -> None:
    """A single database cannot report LSAs under another VRF."""
    text = _capture(_ASBR)
    second = text.replace("VRF default", "VRF BLUE").replace("10.255.1.1", "10.255.1.3")
    with pytest.raises(ParseError, match="VRF BLUE"):
        runtime.parse("nxos", _ASBR, text + "\n" + second)


def test_wrapped_ipv6_interface(runtime: Muninn) -> None:
    """Keep both addresses with the wrapped port even with a new status."""
    command = "show ipv6 interface brief vrf RED"
    text = _capture(command).replace("Lo11 ", "Ethernet100/111.1234\n  ")
    text = text.replace("up/up/up", "starting/down/up")
    ports = runtime.parse("nxos", command, text)["vrfs"]["RED"]["interfaces"]
    port = ports["Ethernet100/111.1234"]
    assert port["protocol_status"] == "starting"
    assert port["link_local"]["address"] == "fe80::5054:ff:fe5d:aeda"
    assert ports["Vlan100"]["link_local"]["address"] == "fe80::505d:aeff:feda:1b08"


def test_missing_ipv6_columns(runtime: Muninn) -> None:
    """Never transfer a padded continuation from an incomplete row."""
    command = "show ipv6 interface brief vrf RED"
    lines = _capture(command).splitlines()
    lines[3] = lines[3].replace("2001:db8:100::2", "--")
    lines[5] = lines[5].replace("up/up/up", "")
    data = runtime.parse("nxos", command, "\n".join(lines))
    vlan = data["vrfs"]["RED"]["interfaces"]["Vlan100"]
    assert vlan["ipv6_addresses"] == {}
    assert vlan["link_local"]["address"] == "fe80::505d:aeff:feda:1b08"
