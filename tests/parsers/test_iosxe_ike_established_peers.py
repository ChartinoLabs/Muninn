"""Check that IKE peer views stay the same through a rekey."""

from pathlib import Path

import pytest

from muninn import Muninn

_FIXTURES = Path(__file__).parent / "iosxe"
_ISAKMP = "show crypto isakmp sa detail"
_IKEV2 = "show crypto ikev2 session"
_ENDPOINTS = ("100.0.10.2", "100.12.134.2")


def _capture(case: str) -> str:
    return (_FIXTURES / case / "input.txt").read_text()


def _isakmp_rekey(old: str = "", new: str = "") -> str:
    """Add a second SA for one peer, with the endpoints in the other order."""
    text = _capture("show_crypto_isakmp_sa_detail/001_ipv4")
    row = next(line for line in text.splitlines() if line.startswith("29493"))
    local, remote = _ENDPOINTS
    second = row.replace("29493", "29500").replace("00:01:12", "23:59:58")
    second = second.replace(f"{local}      {remote}", f"{remote}    {local}  ")
    return text.replace(row, f"{second.replace(old, new)}\n{row}")


def test_isakmp_rekey(runtime: Muninn) -> None:
    """A second SA with the same settings must not change the peer view."""
    before = runtime.parse(
        "iosxe", _ISAKMP, _capture("show_crypto_isakmp_sa_detail/001_ipv4")
    )
    after = runtime.parse("iosxe", _ISAKMP, _isakmp_rekey())
    assert len(after["ipv4_sa"]["connections"]) == 2
    assert after["established_peers"] == before["established_peers"]


def test_isakmp_changed_settings(runtime: Muninn) -> None:
    """Concurrent SAs with different settings must both be reported."""
    result = runtime.parse("iosxe", _ISAKMP, _isakmp_rekey("psk  16", "psk  14"))
    first, second = _ENDPOINTS
    peer = result["established_peers"]["peers"][first][second]
    assert [sa["dh_group"] for sa in peer["associations"]] == [14, 16]


def test_isakmp_unfinished(runtime: Muninn) -> None:
    """An SA without negotiated settings is not an established peer."""
    text = _capture("show_crypto_isakmp_sa_detail/001_ipv4")
    result = runtime.parse("iosxe", _ISAKMP, text.replace("psk  16 ", "psk  -  "))
    assert "established_peers" not in result


def test_isakmp_only_deleted(runtime: Muninn) -> None:
    """A deleted SA is reported but is not an established peer."""
    text = _capture("show_crypto_isakmp_sa_detail/003_deleted_sa")
    live = text[text.index("1004  ") : text.index("1002  ")]
    result = runtime.parse("iosxe", _ISAKMP, text.replace(live, ""))
    assert result["ipv4_sa"]["connections"]["1002"]["deleted"] is True
    assert "established_peers" not in result


def _ikev2_rekey(status: str = "READY", group: str = "21") -> str:
    """Add a second IKE SA and child SA to the first session."""
    text = _capture("show_crypto_ikev2_session/004_ipv6_pqc")
    start = text.index("Tunnel-id")
    child = text.index("Child sa:")
    end = text.index("Session-id:4")
    tunnel = text[start:child].replace("1          none", "7          none")
    tunnel = tunnel.replace("READY", status).replace("DH Grp:21", f"DH Grp:{group}")
    new_child = text[child:end].replace(
        "0x5CFCE807/0x34A549BD", "0x11111111/0x22222222"
    )
    return text[:start] + tunnel + text[start:end] + new_child + text[end:]


@pytest.mark.parametrize("status", ["READY", "DELETE"])
def test_ikev2_rekey(runtime: Muninn, status: str) -> None:
    """New tunnel IDs and SPIs must not change the peer view."""
    before = runtime.parse(
        "iosxe", _IKEV2, _capture("show_crypto_ikev2_session/004_ipv6_pqc")
    )
    after = runtime.parse("iosxe", _IKEV2, _ikev2_rekey(status))
    session = after["vrfs"]["default"]["IPv6"]["3"]
    assert len(session["tunnels"]) == len(session["child_sas"]) == 2
    assert after["established_peers"] == before["established_peers"]


def test_ikev2_changed_settings(runtime: Muninn) -> None:
    """Only finished IKE SAs with different settings add an entry."""
    ready = runtime.parse("iosxe", _IKEV2, _ikev2_rekey(group="19"))
    peers = ready["established_peers"]["default"]["IPv6"]["2001:DB8:1101::131"]
    peer = peers["2001:DB8:1201::122"]
    assert [sa["dh_group"] for sa in peer["ike_sas"]] == [19, 21]
    assert len(peer["child_sas"]) == 1

    pending = runtime.parse("iosxe", _IKEV2, _ikev2_rekey("DELETE", "19"))
    peers = pending["established_peers"]["default"]["IPv6"]["2001:DB8:1101::131"]
    assert [sa["dh_group"] for sa in peers["2001:DB8:1201::122"]["ike_sas"]] == [21]


def test_ikev2_no_ready_tunnel(runtime: Muninn) -> None:
    """A session that is still negotiating has no established peer."""
    text = _capture("show_crypto_ikev2_session/004_ipv6_pqc")
    result = runtime.parse("iosxe", _IKEV2, text.replace("READY", "IN-NEG"))
    assert "established_peers" not in result
