"""Check IOS and IOS-XE crypto details beyond the fixture snapshots."""

from pathlib import Path

import pytest

from muninn import Muninn

_FIXTURES = Path(__file__).parent


@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_ipsec_interface_fields(runtime: Muninn, os: str) -> None:
    """Keep extended device values regardless of structured selector parsing."""
    raw = (
        _FIXTURES / "iosxe/show_crypto_ipsec_sa_detail/002_esn/input.txt"
    ).read_text()
    raw = raw.replace("PFS (Y/N): N, DH group: none", "PFS (Y/N): Y, DH group: group14")
    raw = raw.replace(
        "replay detection support: Y",
        "replay detection support: Y  replay window size: 1024",
    )
    raw += "\nreplay window size: 1024\n"
    command = "show crypto ipsec sa detail"
    result = runtime.parse(os, command, raw)
    fields = result["interfaces"]["Tunnel2"]
    assert fields["replay window size"] == "1024"
    assert fields["PFS (Y/N)"] == "Y, DH group: group14"
    assert fields["replay detection support"] == "Y  replay window size: 1024"
    identity = "(0.0.0.0/0.0.0.0/0/0)"
    selector = result["selectors"]["Tunnel2"][identity][identity]
    assert selector["dh_group"] == "group14"
    assert selector["pfs"] == "Y"
    noise = (
        "\n*Dec 18 10:00:00.000: %SYS-5-CONFIG_I: Configured from console"
        f"\nRP:Router#{command}\nRP:Router#"
    )
    assert runtime.parse(os, command, raw + noise) == result


def test_crypto_session_legacy_values(runtime: Muninn) -> None:
    """Preserve counters with a prefix and literal fields on older peer headers."""
    raw = (_FIXTURES / "ios/show_crypto_session_detail/001_basic/input.txt").read_text()
    raw = raw.replace("#pkts encaps:", "Inbound: #pkts encaps:")
    raw = raw.replace("Desc: VPN to Branch1", "Desc: (none)")
    raw = raw.replace("Capabilities:D", "Capabilities:(none)")
    result = runtime.parse("ios", "show crypto session detail", raw)
    peer = result["sessions"]["10.1.1.1"]
    assert peer["desc"] == "(none)"
    assert (
        peer["ike_sa"]["10.0.0.1"]["500"]["10.1.1.1"]["500"]["capabilities"] == "(none)"
    )
    assert next(iter(peer["ipsec_flow"].values()))["pkts_encaps"] == 14527
