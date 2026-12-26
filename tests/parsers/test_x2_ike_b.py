"""Exercise IOS-XE crypto report variants using captured CLI rows."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_FIXTURES = Path(__file__).parent / "iosxe"
_PEER = "show_crypto_autovpn_session_peerno_2103"
_IPSEC = "show_crypto_ipsec_sa_ipv6_detailed"
_IKE = "show_crypto_ikev2_diagnose_error"


def _capture(case: str) -> str:
    return (_FIXTURES / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "token"),
    [
        (f"{_IPSEC}/001_pqc", "#pkts encrypt: 196"),
        (f"{_IPSEC}/002_unavailable_spis", "IV size: 8 bytes"),
        (f"{_IKE}/002_wrapped_tracebacks", "F6E4"),
        ("show_crypto_autovpn_session/001_two_wans", "10.74.9.190:5062"),
        (f"{_PEER}/001_wan_pairs", "10.10.10.3:4500"),
    ],
)
def test_unreadable_row(runtime: Muninn, case: str, token: str) -> None:
    """Malformed columns and continuations must identify the offending row."""
    raw = _capture(case).replace(token, "damaged", 1)
    row = next(line.strip() for line in raw.splitlines() if "damaged" in line)
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", case.split("/")[0].replace("_", " "), raw)
    assert row in str(exc.value)


@pytest.mark.parametrize("prompt", [False, True])
def test_peer_headings(runtime: Muninn, *, prompt: bool) -> None:
    """The peer-only capture with no rows has no local information to return."""
    raw = _capture(f"{_PEER}/002_headings")
    command = _PEER.replace("_", " ")
    if prompt:
        raw = f"R1#{command}\r\n{raw}\r\nR1#"
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, raw)


def test_peer_down(runtime: Muninn) -> None:
    """Preserve down sessions even without a usable interface or peer endpoint."""
    raw = _capture(f"{_PEER}/001_wan_pairs").replace("2103", "555")
    raw = raw.replace("Connectin", "Down").replace("Vi1", "-")
    raw = raw.replace("10.10.10.3:4500", "N/A", 1)
    result = runtime.parse("iosxe", "show crypto autovpn session peerno 555", raw)
    session = result["sessions"]["555"]["0"]["0"]
    assert session["state"] == "Down"
    assert "interface" not in session and "peer" not in session


def test_duplicate_wan_pair(runtime: Muninn) -> None:
    """A repeated WAN pair must not replace an existing session."""
    raw = _capture(f"{_PEER}/001_wan_pairs")
    with pytest.raises(ParseError, match="Duplicate AutoVPN session"):
        runtime.parse(
            "iosxe", _PEER.replace("_", " "), raw + "\n" + raw.splitlines()[-1]
        )


def test_unavailable_spis(runtime: Muninn) -> None:
    """Keep simultaneous SAs without SPIs and reject repeated connection IDs."""
    raw = _capture(f"{_IPSEC}/002_unavailable_spis")
    first = raw.split("inbound esp sas:", 1)[1].split("inbound ah sas:", 1)[0]
    second = first.replace("2071", "3000").replace("ACTIVE(ACTIVE)", "Idle")
    result = runtime.parse(
        "iosxe", _IPSEC.replace("_", " "), raw.replace(first, first + second)
    )
    table = result["interfaces"]["Tunnel2002"]["selectors"]
    sas = table["(4180::56:0:1/128/0/12346)"]["(4180::151:0:1/128/0/12426)"][
        "inbound_esp_sas"
    ]
    assert sas["2071"]["flow_id"] == "ESG:71"
    assert sas["3000"]["status"] == "Idle"
    with pytest.raises(ParseError, match="Duplicate ESP association"):
        runtime.parse("iosxe", _IPSEC.replace("_", " "), raw.replace(first, first * 2))


@pytest.mark.parametrize(
    "token", ["#pkts encaps: 196", "Status: ACTIVE(ACTIVE)", "current_peer"]
)
def test_duplicate_ipsec_field(runtime: Muninn, token: str) -> None:
    """Duplicate counters and fields in the same block must raise."""
    raw = _capture(f"{_IPSEC}/001_pqc")
    row = next(line for line in raw.splitlines() if token in line)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "iosxe", _IPSEC.replace("_", " "), raw.replace(row, row + "\n" + row, 1)
        )


@pytest.mark.parametrize(
    "case", ["show_crypto_autovpn_session/001_two_wans", f"{_PEER}/001_wan_pairs"]
)
def test_autovpn_echo(runtime: Muninn, case: str) -> None:
    """Both command echoes can precede the report."""
    command = case.split("/")[0].replace("_", " ")
    raw = _capture(case).replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, f"R1#{command}\r\n{raw}\r\nR1#") == (
        runtime.parse("iosxe", command, raw)
    )


def test_blank_autovpn_columns(runtime: Muninn) -> None:
    """A blank cell must leave the next value in its own column."""
    raw = _capture("show_crypto_autovpn_session/001_two_wans")
    for token in ("Friendly", "Connected", "10.10.10.3:4500", "Vi1", "Yes"):
        raw = raw.replace(token, " " * len(token), 1)
    result = runtime.parse("iosxe", "show crypto autovpn session", raw)
    local = result["local_information"]
    assert "nat_type" not in local["local_wans"]["WAN-1"]
    assert set(local["registries"]["1"]["local_wans"]["WAN-1"]) == {"public"}
    wan = result["peers"]["2103"]["peer_wans"]["WAN-1"]
    assert "private" not in wan["1"] and "private" in wan["2"]
    session = result["sessions"]["2103"]["0"]["0"]
    assert "interface" not in session and "initiator" not in session
    assert session["state"] == "Connectin"


def test_partial_autovpn_report(runtime: Muninn) -> None:
    """Keep the address when a port is unset and omit absent tables."""
    raw = _capture("show_crypto_autovpn_session/003_single_wan")
    raw = raw.replace("Device Number: 2003", "Device Number: --")
    raw = raw.replace("TenGigabitEthernet0/0/9", "TenGigabitEthernet0/0/9\n")
    raw = raw.replace(":4500", ":N/A").split("Peer-WAN")[0]
    raw = (
        raw.split("Local-WAN        Status")[0]
        + "Peers learnt"
        + raw.split("Peers learnt")[1]
    )
    result = runtime.parse("iosxe", "show crypto autovpn session", raw)
    local = result["local_information"]
    assert "device_number" not in local
    assert local["local_wans"]["WAN-1"] == {
        "interface": "TenGigabitEthernet0/0/9",
        "private": {"address": "21.21.21.2"},
        "nat_type": "Friendly",
    }
    assert "local_wans" not in local["registries"]["1"]
    assert "peer_wans" not in result["peers"]["2009"]
    assert "sessions" not in result


def test_traceback_wrapping(runtime: Muninn) -> None:
    """Recover a traceback split at frames, addresses, and the last offset."""
    raw = _capture(f"{_IKE}/001_single_error")
    wrapped = raw.replace(" :5DE", "\n:5DE", 1).replace("E000+", "E00\n0+", 1)
    wrapped = wrapped.replace("EDE90", "ED\nE90")
    command = _IKE.replace("_", " ")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, raw
    )


def test_released_ipsec_layout(runtime: Muninn) -> None:
    """Preserve the existing IPv4 lifetime and tolerate diagnostic lines."""
    raw = _capture("show_crypto_ipsec_sa_detail/002_esn")
    raw = raw.replace("(k/sec): (3/92)", "is not applicable")
    command = "show crypto ipsec sa detail"
    expected = runtime.parse("iosxe", command, raw)
    identity = "(0.0.0.0/0.0.0.0/0/0)"
    peer = expected["interfaces"]["Tunnel2"]["selectors"][identity][identity]
    sa = peer["inbound_esp_sas"]["0x50A0FB1C"]
    assert sa["remaining_key_lifetime"] == "is not applicable"
    for token in ("Crypto map tag:", "local  ident", "transform:", "Status:"):
        raw = raw.replace(token, "additional diagnostic\n" + token, 1)
    assert runtime.parse("iosxe", command, raw) == expected


def test_ipv6_optional_fields(runtime: Muninn) -> None:
    """Omit unavailable IPv6 map fields and accept selectors without a VRF."""
    raw = _capture(f"{_IPSEC}/001_pqc").replace("protected vrf: (none)", "")
    raw = raw.replace("Tunnel1-head-0", "--").replace(
        "local addr 2001:DB8:1101::131", "local addr -"
    )
    raw = raw.replace("0x6064CAD7(1617218263)", "[Not Available]")
    result = runtime.parse("iosxe", _IPSEC.replace("_", " "), raw)
    iface = result["interfaces"]["Tunnel1"]
    assert "crypto_map" not in iface and "local_address" not in iface
    peers = iface["selectors"]["(2001:DB8:1101::131/128/47/0)"]
    assert len(peers) == 2
    assert "current_outbound_spi" not in peers["(2001:DB8:1202::123/128/47/0)"]
