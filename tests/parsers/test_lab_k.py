"""Check shared IOS parsers and older fields using edits to IOSv captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_IOS = Path(__file__).parent / "ios"


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show crypto pki trustpoints", "001_self_signed"),
        ("show mpls l2transport vc detail", "001_up_and_down"),
    ],
)
def test_shared_details(runtime: Muninn, command: str, case: str) -> None:
    """Unrelated lines cannot interrupt a section or change a reported value."""
    raw = (_IOS / command.replace(" ", "_") / case / "input.txt").read_text()
    (ios,) = runtime.registry.get_parser_candidates("ios", command)
    (xe,) = runtime.registry.get_parser_candidates("iosxe", command)
    assert ios.parser_cls is xe.parser_cls
    noise = "\n    Additional information: 9\n    Another feature is active\n"
    edited = noise + noise.join(raw.splitlines()) + noise
    expected = runtime.parse("ios", command, raw)
    for os in ("ios", "iosxe"):
        assert runtime.parse(os, command, edited) == expected


@pytest.mark.parametrize("with_serial", [True, False])
def test_trustpoint_status(runtime: Muninn, with_serial: bool) -> None:
    """Keep free-form status text separate from labeled console messages."""
    raw = (_IOS / "show_crypto_pki_trustpoints/001_self_signed/input.txt").read_text()
    if not with_serial:
        raw = raw.replace("Serial Number (hex): 01", "")
    raw = raw.replace(
        "Persistent self-signed certificate trust point", "Enrollment pending."
    )
    raw += "\n    Certificate count: 1\nR1#"
    result = runtime.parse("iosxe", "show crypto pki trustpoints", raw)
    assert (
        result["trustpoints"]["TP-self-signed-4000000001"]["status"]
        == "Enrollment pending."
    )


@pytest.mark.parametrize(
    ("original", "broken"),
    [
        ("transit packet drops:", "transit packet drops"),
        ("transit byte totals:", "damaged:"),
        ("MTU: local", "MTU local"),
        ("Interworking type is Ethernet", "Interworking type is"),
    ],
)
def test_damaged_vc_row(runtime: Muninn, original: str, broken: str) -> None:
    """A missing separator or value must not hide a recognizable VC row."""
    raw = (
        _IOS / "show_mpls_l2transport_vc_detail/001_up_and_down/input.txt"
    ).read_text()
    with pytest.raises(ParseError, match=broken):
        runtime.parse(
            "ios", "show mpls l2transport vc detail", raw.replace(original, broken, 1)
        )


def test_policy_actions(runtime: Muninn) -> None:
    """Preserve repeated matches, both bandwidth units, and policing statistics."""
    raw = (_IOS / "show_policy-map/010_iosv/input.txt").read_text()
    raw = raw.replace(
        "priority 128 (kbps)",
        """Match: dscp af41
      Match: dscp cs4
      bandwidth 256 (kbps)
      queue-limit 64 packets""",
    )
    raw = raw.replace("fair-queue", "shape average 1000000")
    raw += """
       conformed 15 packets, 9600 bytes
       exceeded 2 packets, 1280 bytes
    Class class-default
      bandwidth 30%
      service-policy VOICE
"""
    maps = runtime.parse("ios", "show policy-map", raw)["policy_maps"]
    voice = maps["VOICE"]["classes"]
    assert voice["LABCLASS"] == {
        "match": ["dscp af41", "dscp cs4"],
        "bandwidth": {"kbps": 256},
        "queue_limit": {"packets": 64},
    }
    assert voice["class-default"]["shape"] == {"type": "average", "cir_bps": 1000000}
    edge = maps["EDGE"]["classes"]
    assert edge["class-default"] == {
        "bandwidth": {"percent": 30},
        "service_policy": "VOICE",
    }
    police = edge["LABCLASS"]["police"]
    assert (police["conform_packets"], police["conform_bytes"]) == (15, 9600)
    assert (police["exceed_packets"], police["exceed_bytes"]) == (2, 1280)


def test_session_flow_details(runtime: Muninn) -> None:
    """Keep legacy per-peer status and flow counters separate from SA details."""
    raw = (_IOS / "show_crypto_session_detail/010_iosv/input.txt").read_text()
    raw = raw.replace(
        "Peer: 10.21.0.2 port 500 fvrf: (none) ivrf: (none)",
        "Peer: 10.21.0.2 port 500\n  Session status: UP-ACTIVE\n  FVRF: none",
    )
    raw += """
    #pkts encaps: 19, #pkts encrypt: 18, #pkts digest: 17
    #pkts decaps: 16, #pkts decrypt: 15, #pkts verify: 14
    #pkts compressed: 1, #pkts decompressed: 2
    #pkts not compressed: 5, #pkts compr. failed: 6
    #pkts not decompressed: 7, #pkts decompress failed: 8
    #send errors: 3, #recv errors: 4
    local crypto endpt.: 10.21.0.1, remote crypto endpt.: 10.21.0.2
    path mtu 1492, ip mtu 1500, ip mtu idb Gi0/1
    current outbound spi: 0x397c36ee
"""
    associations = (("inbound", "0x658F7C11", 2076), ("outbound", "0x397C36EE", 2075))
    for direction, spi, conn_id in associations:
        raw += f"""
    {direction} esp sas:
      spi: {spi}({int(spi, 16)})
       transform: esp-256-aes esp-sha256-hmac
       in use settings ={{Tunnel, }}
       conn id: {conn_id}, flow_id: CSR:76, sibling_flags FFFFFFFF80000048
       sa timing: remaining key lifetime (k/sec): (4151453/3593)
       replay detection support: Y
    {direction} ah sas:
    {direction} pcp sas:
"""
    sessions = runtime.parse("ios", "show crypto session detail", raw)["sessions"]
    peer = sessions["10.21.0.2"]
    assert peer["session_status"] == "UP-ACTIVE"
    assert "fvrf" not in peer
    (flow,) = peer["ipsec_flow"].values()
    assert flow["pkts_encaps"] == 19
    assert flow["pkts_encrypt"] == 18
    assert flow["pkts_digest"] == 17
    assert flow["pkts_decaps"] == 16
    assert flow["pkts_decrypt"] == 15
    assert flow["pkts_verify"] == 14
    assert flow["counters"] == {
        "#pkts compressed": 1,
        "#pkts decompressed": 2,
        "#pkts not compressed": 5,
        "#pkts compr. failed": 6,
        "#pkts not decompressed": 7,
        "#pkts decompress failed": 8,
        "#send errors": 3,
        "#recv errors": 4,
    }
    assert flow["local_crypto_endpt"] == "10.21.0.1"
    assert flow["remote_crypto_endpt"] == "10.21.0.2"
    assert (flow["path_mtu"], flow["ip_mtu"], flow["ip_mtu_idb"]) == (
        1492,
        1500,
        "GigabitEthernet0/1",
    )
    assert flow["current_outbound_spi"] == "0x397C36EE"
    for direction, spi, conn_id in associations:
        assert flow[f"{direction}_esp_sas"][spi] == {
            "spi": spi,
            "spi_decimal": int(spi, 16),
            "transform": "esp-256-aes esp-sha256-hmac",
            "in_use_settings": "Tunnel",
            "conn_id": conn_id,
            "flow_id": "CSR:76",
            "sibling_flags": "FFFFFFFF80000048",
            "remaining_key_lifetime": "(4151453/3593)",
            "replay_detection_support": "Y",
        }
