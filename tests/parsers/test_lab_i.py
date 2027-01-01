"""Exercise family boundaries and malformed rows in IOS-XE tunnel and VRRP reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(command: str, case: str) -> str:
    root = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(root.glob(f"{case}_*/input.txt")).read_text()


def test_dmvpn_family_order(runtime: Muninn) -> None:
    """Keep the same peers when IPv6 comes first or stands alone."""
    raw = _capture("show dmvpn", "004")
    split = raw.index("Interface: Tunnel0, IPv6")
    ipv4, ipv6 = raw[raw.index("Interface:") : split], raw[split:]
    tunnel = runtime.parse("iosxe", "show dmvpn ipv6", ipv6)["interfaces"]["Tunnel0"]
    scoped = runtime.parse("iosxe", "show dmvpn ipv6 interface Tu0", ipv6)
    assert scoped["interfaces"]["Tunnel0"] == tunnel
    for os in ("ios", "iosxe"):
        alone = runtime.parse(os, "show dmvpn", ipv6)["interfaces"]["Tunnel0"]
        assert alone == {"address_family": "IPv6", **tunnel}
        both = runtime.parse(os, "show dmvpn", ipv6 + ipv4)
        assert both == runtime.parse(os, "show dmvpn", raw)


@pytest.mark.parametrize("family", ["IPv4", "IPv6"])
def test_dmvpn_duplicate_section(runtime: Muninn, family: str) -> None:
    """Reusing an interface is valid only for a different family."""
    raw = _capture("show dmvpn", "005")
    repeated = raw[raw.index(f"Interface: Tunnel0, {family}") :]
    with pytest.raises(ParseError, match=f"Duplicate.*{family}"):
        runtime.parse("iosxe", "show dmvpn", raw + repeated)


@pytest.mark.parametrize(
    "command",
    ["show vrrp brief", "show vrrp brief all", "show vrrp interface Gi2 brief"],
)
def test_vrrp_brief_families(runtime: Muninn, command: str) -> None:
    """All brief forms reject a repeated family within a group."""
    raw = _capture("show vrrp brief", "003")
    expected = runtime.parse("iosxe", "show vrrp brief", raw)
    assert runtime.parse("iosxe", command, raw) == expected
    with pytest.raises(ParseError, match="Duplicate.*IPv6"):
        runtime.parse("iosxe", command, raw + raw.splitlines()[-1])


@pytest.mark.parametrize(
    ("command", "case", "old", "bad"),
    [
        ("show dmvpn", "004", "172.16.0.2", "broken"),
        ("show dmvpn", "005", "# Ent: 1", "# Ent: broken"),
        ("show dmvpn", "004", "NHRP Peers:2", "NHRP Peers:2broken"),
        ("show dmvpn", "004", "2.Peer NBMA", "2.Peer broken"),
        ("show dmvpn detail", "001", "2.Peer NBMA", "2.Peer broken"),
        ("show dmvpn detail", "001", "172.16.0.2/32", "172.16.0.2/32\nbroken"),
        ("show dmvpn detail", "002", "IPv4 NHS:", "IPv4 NHS:\nbroken"),
        ("show dmvpn detail", "002", "Socket State: Open", "broken"),
        ("show dmvpn detail", "001", "172.16.0.2/32", "broken"),
        ("show dmvpn detail", "002", "priority = 0", "priority = broken"),
        ("show dmvpn detail", "002", "NBMA Address:", "broken"),
        ("show dmvpn detail", "002", "drop 0", "drop broken"),
        ("show vrrp brief", "003", "IPv4 120", "IPv4 broken"),
        ("show vrrp brief", "003", "N   Y", "N   broken"),
    ],
)
def test_bad_row(runtime: Muninn, command: str, case: str, old: str, bad: str) -> None:
    """A damaged row cannot disappear among valid ones."""
    raw = _capture(command, case)
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", command, raw.replace(old, bad, 1))


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show dmvpn", "003"),
        ("show dmvpn", "004"),
        ("show dmvpn ipv6", "001"),
        ("show dmvpn detail", "002"),
        ("show vrrp brief", "003"),
    ],
)
def test_interleaved_messages(runtime: Muninn, command: str, case: str) -> None:
    """Skip unrelated lines even inside legends and wrapped peer records."""
    raw = _capture(command, case)
    edited = "\nWidget count: 5\n".join(raw.splitlines())
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, raw
    )


def test_duplicate_target(runtime: Muninn) -> None:
    """A second peer number cannot replace the same target under the same NBMA."""
    raw = _capture("show dmvpn detail", "001")
    edited = raw.replace("FE80::172:2/128", "2001:DB8:172::2/128")
    with pytest.raises(ParseError, match="Duplicate.*2001:DB8:172::2/128"):
        runtime.parse("iosxe", "show dmvpn detail", edited)


def test_summary_counts(runtime: Muninn) -> None:
    """Omit unreported counts without borrowing a previous peer's count."""
    raw = _capture("show dmvpn", "004").replace("Peers:2", "Peers:--")
    raw = raw.replace("1 10.20.0.3", "- 10.20.0.3")
    tunnel = runtime.parse("iosxe", "show dmvpn", raw)["interfaces"]["Tunnel0"]
    assert "nhrp_peer_count" not in tunnel
    assert "entry_count" not in tunnel["peers"]["172.16.0.3"][0]
    with pytest.raises(ParseError, match="Duplicate.*Type"):
        runtime.parse(
            "iosxe",
            "show dmvpn",
            raw.replace("Type:", "Type:Hub, NHRP Peers:1,\nType:", 1),
        )


def test_wrapped_nbma_messages(runtime: Muninn) -> None:
    """A numeric message cannot replace a wrapped address."""
    raw = _capture("show dmvpn", "003")
    edited = raw.replace("::122\n", "::122\n123 messages\n10.20.0.1 unreachable\n")
    assert runtime.parse("iosxe", "show dmvpn", edited) == runtime.parse(
        "iosxe", "show dmvpn", raw
    )


def test_detail_wrapped_targets(runtime: Muninn) -> None:
    """Both continued targets belong to the same wide NBMA address."""
    raw = _capture("show dmvpn detail", "001")
    row = next(line for line in raw.splitlines() if line.endswith("172.16.0.2/32"))
    tail = row[row.index("172.16.0.2") :]
    second = tail.replace("UP 00:03:15     D", "IDLE never       ").replace(
        ".2/32", ".9/32"
    )
    edited = raw.replace(row, f"    2 2001:DB8:1201::122\n    {tail}\n    {second}")
    result = runtime.parse("iosxe", "show dmvpn detail", edited)
    peers = result["interfaces"]["Tunnel0"]["address_families"]["IPv4"]["peers"]
    targets = peers["2001:DB8:1201::122"]["targets"]
    assert set(targets) == {"172.16.0.2/32", "172.16.0.9/32"}
    assert targets["172.16.0.9/32"] == {
        "entry_count": 2,
        "peer_tunnel_address": "172.16.0.2",
        "state": "IDLE",
        "uptime": "never",
    }


def test_detail_down_tunnel(runtime: Muninn) -> None:
    """Optional controls and session sections can disappear independently."""
    raw = _capture("show dmvpn detail", "002").split("Crypto Session Details:")[0]
    raw = raw.replace("up/up", "administratively down/down")
    raw = (
        raw.replace("Interface State Control: Disabled", "")
        .replace("nhrp event-publisher : Disabled", "")
        .replace(', Protect "CAP-DMVPN"', "")
    )
    tunnel = runtime.parse("iosxe", "show dmvpn detail", raw)["interfaces"]["Tunnel0"]
    assert "crypto_sessions" not in tunnel
    for family in tunnel["address_families"].values():
        assert family["state"] == "administratively down"
        assert (
            not {"protect", "interface_state_control", "nhrp_event_publisher"}
            & family.keys()
        )


def test_detail_sparse_traffic(runtime: Muninn) -> None:
    """Keep a wrapped IKE endpoint and adjacent reported counters."""
    raw = _capture("show dmvpn detail", "002").replace(" remote ", "\n   remote ")
    raw = raw.replace("Crypto Session Details:", "Crypto Session Details :")
    raw = raw.replace("connid:1001", "connid:--").replace(
        "Active SAs: 2", "Active SAs: -"
    )
    raw = raw.replace("drop 0 life (KB/Sec) 0/", "drop N/A life (KB/Sec) -/", 1)
    result = runtime.parse("iosxe", "show dmvpn detail", raw)
    session = result["interfaces"]["Tunnel0"]["crypto_sessions"]["10.20.0.1"]
    assert "connid" not in session["ike_sa"]
    flow = next(iter(session["ipsec_flow"].values()))
    assert "active_sas" not in flow
    assert flow["inbound"] == {"packets": 0, "lifetime_seconds": 3395}
    assert flow["outbound"]["drops"] == 0


def test_sparse_vrrp_rows(runtime: Muninn) -> None:
    """A blank flag or address never shifts another value across columns."""
    raw = _capture("show vrrp brief", "003").replace("Gi2 ", "Gi1/0/1.12345\n ")
    raw = raw.replace("120     0  N   Y", "N/A     0  N    ").replace("10.20.0.254", "")
    raw = raw.replace("3609  N", "  --  -").replace("FE80::5054:FF:FED5:EFB7", " " * 23)
    result = runtime.parse("iosxe", "show vrrp brief", raw)
    groups = result["interfaces"]["GigabitEthernet1/0/1.12345"]["groups"]
    v4, v6 = (groups["10"]["address_families"][key] for key in ("IPv4", "IPv6"))
    assert v4["owner"] is False and v4["master_address"] == "10.20.0.1"
    assert not {"priority", "preempt", "group_address"} & v4.keys()
    assert v6["preempt"] is True and v6["group_address"] == "FE80::254"
    assert not {"time", "owner", "master_address"} & v6.keys()


@pytest.mark.parametrize(
    ("command", "case", "lines"),
    [
        ("show vrrp brief", "001", 1),
        ("show vrrp brief", "003", 1),
        ("show mpls l2transport vc", "004", 2),
    ],
)
def test_empty_table_with_prompts(
    runtime: Muninn, command: str, case: str, lines: int
) -> None:
    """Prompt decoration does not turn a bare heading into a malformed table."""
    heading = "\r\n".join(_capture(command, case).splitlines()[:lines])
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, f"R1#{command}\r\n{heading}\r\nR1#")


def test_detail_blank_uptime(runtime: Muninn) -> None:
    """Leave the attribute in its column when UpDn Tm is blank."""
    raw = _capture("show dmvpn detail", "001").replace("00:03:15", " " * 8, 1)
    result = runtime.parse("iosxe", "show dmvpn detail", raw)
    peers = result["interfaces"]["Tunnel0"]["address_families"]["IPv4"]["peers"]
    target = peers["10.20.0.2"]["targets"]["172.16.0.2/32"]
    assert target["attribute"] == "D"
    assert "uptime" not in target


def test_vrrp_invalid_flag_without_group_address(runtime: Muninn) -> None:
    """A missing address cannot turn an invalid Pre flag into the state."""
    raw = _capture("show vrrp brief", "003").replace("10.20.0.254", "")
    with pytest.raises(ParseError, match="broken"):
        runtime.parse("iosxe", "show vrrp brief", raw.replace("N   Y", "N   broken", 1))
