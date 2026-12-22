"""Check IOS and IOS-XE crypto details beyond the fixture snapshots."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError
from muninn.parsers.iosxe.show_crypto_gdoi_rekey_sa import ShowCryptoGdoiRekeySaParser

_FIXTURES = Path(__file__).parent


def test_gdoi_rekey_connection_ids() -> None:
    """Keep printed order and scope connection IDs to each endpoint pair."""
    raw = (
        _FIXTURES
        / "iosxe/show_crypto_gdoi_rekey_sa/002_overlapping_associations/input.txt"
    ).read_text()
    row = raw.splitlines()[-1]
    other = row.replace("3.3.1.1", "3.3.1.2")
    peers = ShowCryptoGdoiRekeySaParser.parse(f"{raw}\n{other}")["peers"]["1.1.1.1"]
    assert list(peers["3.3.1.1"]["connections"]) == ["1712", "1711"]
    assert list(peers["3.3.1.2"]["connections"]) == ["1711"]

    with pytest.raises(ParseError, match="Duplicate GDOI connection ID 1711") as exc:
        ShowCryptoGdoiRekeySaParser.parse(f"{raw}\n{row}")
    assert isinstance(exc.value.__cause__, ValueError)


@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_ipsec_selector_fields(runtime: Muninn, os: str) -> None:
    """Keep named VRFs, DH groups and both forms of replay window size."""
    raw = (
        _FIXTURES / "iosxe/show_crypto_ipsec_sa_detail/002_esn/input.txt"
    ).read_text()
    raw = raw.replace("PFS (Y/N): N, DH group: none", "PFS (Y/N): Y, DH group: group14")
    raw = raw.replace(
        "replay detection support: Y",
        "replay detection support: Y  replay window size: 1024",
    )
    raw = raw.replace("protected vrf: (none)", "protected vrf: blue")
    raw += "\nreplay window size: 512\n"
    command = "show crypto ipsec sa detail"
    result = runtime.parse(os, command, raw)
    fields = result["interfaces"]["Tunnel2"]
    identity = "(0.0.0.0/0.0.0.0/0/0)"
    selector = fields["selectors"][identity][identity]
    assert selector["protected_vrf"] == "blue"
    assert selector["replay_window_size"] == 512
    for key in ("inbound_esp_sas", "outbound_esp_sas"):
        sa = next(iter(selector[key].values()))
        assert sa["replay_detection_support"] == "Y"
        assert sa["replay_window_size"] == 1024
    assert selector["dh_group"] == "group14"
    assert selector["pfs"] == "Y"
    noise = (
        "\n*Dec 18 10:00:00.000: %SYS-5-CONFIG_I: Configured from console"
        f"\nRP:Router#{command}\nRP:Router#"
    )
    assert runtime.parse(os, command, raw + noise) == result


def test_ipsec_protected_vrf_per_selector(runtime: Muninn) -> None:
    """Two peers on the same tunnel can protect different VRFs."""
    raw = (
        _FIXTURES / "iosxe/show_crypto_ipsec_sa_detail/003_multiple_peers/input.txt"
    ).read_text()
    raw = raw.replace("protected vrf: (none)", "protected vrf: blue", 1)
    raw = raw.replace("protected vrf: (none)", "protected vrf: red", 1)
    result = runtime.parse("iosxe", "show crypto ipsec sa detail", raw)
    tunnel = result["interfaces"]["Tunnel1"]
    assert "protected_vrf" not in tunnel
    peers = tunnel["selectors"]["(11.0.10.131/255.255.255.255/47/0)"]
    assert peers["(22.51.51.123/255.255.255.255/47/0)"]["protected_vrf"] == "blue"
    assert peers["(21.50.50.122/255.255.255.255/47/0)"]["protected_vrf"] == "red"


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
