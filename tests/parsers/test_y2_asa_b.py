"""Edge cases derived from the ASA command captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(command: str) -> str:
    folder = Path(__file__).with_name("cisco_asa") / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize("command", ["dir", "ping"])
def test_unreadable_row(command: str) -> None:
    """Malformed data before a valid summary must still raise."""
    lines = _capture(command).splitlines()
    lines.insert(-1, "unreadable row")
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn.parse("asa", command, "\n".join(lines))


def test_down_neighbor() -> None:
    """A peer can lose its role, timer, and priority."""
    command = "show ospf neighbor"
    text = _capture(command).replace(
        "1   FULL/DR         0:00:30", "-   DOWN/  -   N/A"
    )
    peer = Muninn.parse("asa", command, text)["neighbors"]["Transit"]["192.168.100.3"]
    assert peer == {"state": "DOWN", "address": "192.168.100.3"}


def test_duplicate_session() -> None:
    """The session index must remain unique across logins."""
    command = "show vpn-sessiondb anyconnect"
    text = _capture(command).replace("47520", "57045")
    with pytest.raises(ParseError, match="smithj"):
        Muninn.parse("asa", command, text)


def test_inactive_ike() -> None:
    """A session can have no tunnel block."""
    command = "show crypto ikev2 sa"
    text = _capture(command).split("Tunnel-id")[0]
    text = text.replace("UP-ACTIVE", "DOWN").replace("count:1", "count:0")
    result = Muninn.parse("asa", command, text.replace("count:2", "count:0"))
    assert result["sessions"]["1"] == {
        "status": "DOWN",
        "ike_count": 0,
        "child_count": 0,
    }


def test_pool_name_and_missing_counter() -> None:
    """The pool name is a command argument and a missing counter stays absent."""
    text = _capture("show ip local pool test1").replace("test1", "pool_blue")
    result = Muninn.parse(
        "asa", "show ip local pool pool_blue", text.replace(" 0 ", " - ")
    )
    assert "held" not in result["ranges"]["192.168.1.144"]


def test_unknown_license_field() -> None:
    """Check data within a section as well as after the final section."""
    command = "show license all"
    text = _capture(command).replace("Smart Account:", "Bad field:")
    with pytest.raises(ParseError, match="Bad field"):
        Muninn.parse("asa", command, text)


def test_map_sequences_can_share_selectors() -> None:
    """Identical selectors can belong to two different map sequences."""
    command = "show crypto ipsec sa"
    text = _capture(command)
    first = text.index("Crypto map tag: COLO-MAP")
    second = text.index("Crypto map tag: COLO-MAP", first + 1)
    other = text[first:second].replace("seq num: 2", "seq num: 3")
    result = Muninn.parse("asa", command, text[:second] + other)
    assert set(result["interfaces"]["COLO"]["COLO-MAP"]["sequences"]) == {"2", "3"}
    with pytest.raises(ParseError, match="COLO-MAP"):
        Muninn.parse("asa", command, text[:second] + text[first:second])


@pytest.mark.parametrize("command", ["ping", "show vpn-sessiondb anyconnect"])
def test_shared_ftd_result(command: str) -> None:
    """Both platforms expose the same probe or client session fields."""
    text = _capture(command).replace("\n", "\r\n")
    asa = Muninn.parse("asa", command, f"asa/ctx#{command}\r\n{text}\r\nasa/ctx#")
    assert asa == Muninn.parse("ftd", command, text)


def test_ping_missing_rtt() -> None:
    """Keep the other round-trip times when the minimum is absent."""
    text = _capture("ping").replace("1/2/10", "-/2/10")
    data = Muninn.parse("asa", "ping", "asa#ping 192.168.10.45\n" + text)
    assert "rtt_min_ms" not in data and data["rtt_avg_ms"] == 2


def test_directory_echo_and_missing_size() -> None:
    """Skip a directory command echo and omit a missing file size."""
    text = _capture("dir").replace("74369568", "-")
    files = Muninn.parse("asa", "dir", "asa#dir\n" + text)["files"]
    assert "size" not in files["asa951-lfbff-k8.spa"]


def test_context_columns() -> None:
    """Leave blank cells empty and distinguish a malformed total from a row."""
    command = "show context"
    text = _capture(command).replace("Vlan100,Vlan200", " " * 15)
    text = text.replace("pod2             ", "long_context_name_2\n                 ")
    text = text.replace("Contexts: 3", "Contexts: --")
    data = Muninn.parse("asa", command, text)
    assert "total_active_security_contexts" not in data
    assert "interfaces" not in data["contexts"]["pod1"]
    assert data["contexts"]["long_context_name_2"]["resource_class"] == "111"
    with pytest.raises(ParseError, match="this is a garbage row"):
        Muninn.parse(
            "asa", command, text.replace("pod1 ", "this is a garbage row\npod1 ")
        )
    with pytest.raises(ParseError, match="bad total"):
        Muninn.parse(
            "asa", command, text.replace("Contexts: --", "Contexts: bad total")
        )


def test_absent_context_status() -> None:
    """A placeholder is not a context status."""
    command = "show context detail"
    text = _capture(command).replace("has been created", "N/A")
    assert "status" not in Muninn.parse("asa", command, text)["contexts"]["pod1"]


def test_blank_pool_columns() -> None:
    """A missing mask and held count leave the other counters intact."""
    command = "show ip local pool test1"
    text = _capture(command).replace("255.255.255.252", " " * 15).replace(" 0 ", "   ")
    entry = Muninn.parse("asa", command, text)["ranges"]["192.168.1.144"]
    assert entry == {"end": "192.168.1.147", "free": 2, "in_use": 2}


def test_sparse_channel_members() -> None:
    """Keep member flags on wrapped lines and after empty columns."""
    command = "show port-channel summary"
    text = _capture(command).replace("LACP          No", "              No", 1)
    text = text.replace(
        "Gi0/1(P)", "\n                                              Gi0/1(D)"
    )
    text = text.replace("No     Gi0/2(P)   Gi0/3(P)", "       Gi0/2(P)   Gi0/3(P)")
    groups = Muninn.parse("asa", command, text)["groups"]
    assert "protocol" not in groups["1"] and groups["1"]["span_cluster"] == "No"
    assert groups["1"]["ports"]["GigabitEthernet0/1"] == "D"
    assert "span_cluster" not in groups["2"] and len(groups["2"]["ports"]) == 2


@pytest.mark.parametrize("name", ["long_name_123", "long_name_1234\n             "])
def test_short_ospf_row(name: str) -> None:
    """Keep a full-width or wrapped name separate from the process ID."""
    command = "show ospf interface brief"
    text = (
        _capture(command)
        .replace("Outside      ", name)
        .replace("10   P2P 1/1", "-   QUIET")
    )
    row = Muninn.parse("asa", command, text)["processes"]["101"]["101"][name.strip()]
    assert (
        row["state"] == "QUIET" and "neighbors_count" not in row and "cost" not in row
    )


def test_blank_neighbor_timer() -> None:
    """Blank dead time must leave the address in place."""
    command = "show ospf neighbor"
    text = _capture(command).replace("0:00:07", " " * 7)
    peer = Muninn.parse("asa", command, text)["neighbors"]["Outside"]["10.10.100.9"]
    assert peer["address"] == "10.255.100.9" and "dead_time" not in peer


def test_ike_peer_columns() -> None:
    """Separate peers and keep SHA in its own column after a blank cipher."""
    command = "show crypto ikev1 sa detail"
    text = _capture(command).replace("2 209.", "1 209.").replace("3des", "    ")
    text = text.replace("86400", "").replace("User", "    ")
    entry = Muninn.parse("asa", command, text)["associations"]["209.165.200.226"]["1"]
    assert (
        "type" not in entry
        and entry["hash"] == "SHA"
        and "encryption" not in entry
        and "lifetime" not in entry
    )


def test_sparse_ike_tunnel() -> None:
    """Keep a lone role or status in its own column."""
    command = "show crypto ikev2 sa"
    text = _capture(command).replace("READY", "     ").replace("/500", "/-")
    tunnel = Muninn.parse("asa", command, text)["sessions"]["1"]["tunnels"]["3686011"]
    assert tunnel["role"] == "INITIATOR" and "status" not in tunnel
    assert "port" not in tunnel["local"]
    text = _capture(command).replace("INITIATOR", "")
    tunnel = Muninn.parse("asa", command, text)["sessions"]["1"]["tunnels"]["3686011"]
    assert tunnel["status"] == "READY" and "role" not in tunnel


def test_empty_esp_direction() -> None:
    """Preserve an explicitly empty direction while omitting an absent one."""
    command = "show crypto ipsec sa"
    text = _capture(command).split("inbound esp sas:")[0] + "inbound esp sas:"
    table = Muninn.parse("asa", command, text)["interfaces"]["outside2"]["def"][
        "selectors"
    ]
    row = table["0.0.0.0/0.0.0.0/0/0"]["172.20.0.21/255.255.255.255/0/0"]
    assert row["inbound_esp_sas"] == {} and "outbound_esp_sas" not in row


def test_sparse_vpn_peer() -> None:
    """Match sparse peer and load tables by address and reject duplicate peers."""
    command = "show vpn load-balancing"
    text = _capture(command).replace("n/a", "   ").replace("5  ASA-VASA", "   ASA-VASA")
    text = text.replace("Enabled    Master", "           Master")
    data = Muninn.parse("asa", command, text.replace("2      1%", "       1%"))
    assert "status" not in data and data["role"] == "Master"
    peer = data["peers"]["10.246.0.1"]
    assert "priority" not in peer and data["peer_count"] == 1
    assert peer["other_vpn"] == {"limit": 250, "load_pct": 1}
    duplicate = "-    -  -  -  10.246.0.1"
    with pytest.raises(ParseError, match="10.246.0.1"):
        Muninn.parse("asa", command, text.replace("Backup", duplicate + "\nBackup"))


def test_blank_tunnel_field() -> None:
    """A blank encapsulation is a field in the current tunnel."""
    command = "show vpn-sessiondb detail l2l"
    text = _capture(command).replace("Encapsulation: Tunnel", "Encapsulation:")
    entry = Muninn.parse("asa", command, text)["connections"]["6539"]
    assert "encapsulation" not in entry["tunnels"]["IPsec"]["6539.2"]


def test_legacy_session_algorithms() -> None:
    """Session algorithms without protocol counts remain unqualified."""
    command = "show vpn-sessiondb webvpn"
    text = _capture(command).replace("Clientless: (1)", "")
    session = Muninn.parse("asa", command, text)["sessions"]["3"]
    assert session["session_encryption"] == "AES128"
    assert session["session_hashing"] == "SHA256"


def test_empty_ike_with_prompt() -> None:
    """A framed no-SA response is still empty output."""
    command = "show crypto ikev2 sa"
    text = f"asa/ctx#{command}\r\nThere are no IKEv2 SAs\r\nasa/ctx#"
    with pytest.raises(EmptyOutputError):
        Muninn.parse("asa", command, text)


def test_blank_ospf_address_and_repeated_process_interface() -> None:
    """Keep a shared interface distinct by process when its address is absent."""
    command = "show ospf interface brief"
    text = _capture(command)
    line = text.splitlines()[1].replace("10.10.100.10/255.255.255.248", " " * 28)
    data = Muninn.parse("asa", command, text + "\n" + line.replace("101", "102", 1))
    assert "ip_address" in data["processes"]["101"]["101"]["Outside"]
    assert "ip_address" not in data["processes"]["102"]["101"]["Outside"]


def test_indented_hashing() -> None:
    """A standalone indented FTD hashing label starts the first column."""
    command = "show vpn-sessiondb anyconnect"
    text = _capture(command)
    indented = text.replace("Hashing", "  Hashing")
    assert Muninn.parse("ftd", command, indented) == Muninn.parse("ftd", command, text)
