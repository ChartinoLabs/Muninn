"""Check IOS-XE VPN row boundaries and interleaved CLI noise."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError

_FIXTURES = Path(__file__).parent / "iosxe"


@pytest.mark.parametrize(
    ("fixture", "original", "replacement"),
    [
        ("show_crypto_ikev2_sa/001_ipv4", "READY", "READY extra"),
        ("show_crypto_ikev2_sa/001_ipv4", "66.66.66.2/500", ""),
        ("show_crypto_map/002_multiple_peers", "3600 seconds", "3600"),
        (
            "show_ip_nhrp/001_static_and_dynamic",
            "100.0.0.100/32 via",
            "100.0.0.100 via",
        ),
        ("show_ip_nhrp/001_static_and_dynamic", "100.0.0.100/32 via 100.0.0.100", ""),
        ("show_crypto_ikev2_sa_detail/001_remote_subnets", "255.0.0.0", ""),
        ("show_crypto_ikev2_sa_detail/001_remote_subnets", "13.0.0.0", "10.0.0.0"),
        ("show_crypto_ikev2_session/004_ipv6_pqc", "->    2001:", "2001:"),
        ("show_crypto_ikev2_session/004_ipv6_pqc", "0x34A549BD", ""),
    ],
)
def test_damaged_vpn_row(
    runtime: Muninn, fixture: str, original: str, replacement: str
) -> None:
    """A damaged row must never silently merge with another record."""
    raw = (_FIXTURES / fixture / "input.txt").read_text()
    command = fixture.split("/")[0].replace("_", " ")
    assert original in raw
    with pytest.raises(ParseError):
        runtime.parse("iosxe", command, raw.replace(original, replacement, 1))


def test_selector_noise(runtime: Muninn) -> None:
    """An arrow in a log message does not identify a selector."""
    raw = (_FIXTURES / "show_crypto_ikev2_session/004_ipv6_pqc/input.txt").read_text()
    command = "show crypto ikev2 session"
    noise = "%LINK-3-UPDOWN: Gi0/1 down -> up"
    noisy = raw.replace("Child sa:", f"Child sa:\n{noise}")
    assert runtime.parse("iosxe", command, noisy) == runtime.parse(
        "iosxe", command, raw
    )


def test_crypto_map_noise(runtime: Muninn) -> None:
    """A log with braces must not become a transform set."""
    raw = (_FIXTURES / "show_crypto_map/002_multiple_peers/input.txt").read_text()
    command = "show crypto map"
    noisy = raw + "\n%SYS-5-CONFIG_I: {configuration changed}\n"
    assert runtime.parse("iosxe", command, noisy) == runtime.parse(
        "iosxe", command, raw
    )


def test_ikev2_column_values(runtime: Muninn) -> None:
    """Keep independent authentication values, flags and printed time units."""
    raw = (
        _FIXTURES / "show_crypto_ikev2_session/003_child_details/input.txt"
    ).read_text()
    raw = raw.replace("ah_hmac: None", "ah_hmac: SHA512").replace(
        "esp_hmac: SHA256", "esp_hmac: None"
    )
    raw = raw.replace("Auth verify: PSK", "Auth verify: RSA Signature, QR, Other")
    raw = raw.replace("not ", "").replace("READY", "NEGOTIATING")
    result = runtime.parse("iosxe", "show crypto ikev2 session", raw)
    session = result["vrfs"]["default"]["IPv4"]["3"]
    tunnel = session["tunnels"]["1"]
    assert tunnel["status"] == "NEGOTIATING"
    assert tunnel["auth_verify"] == "RSA Signature"
    assert tunnel["flags"] == ["Other"]
    assert tunnel["qr"] is True
    assert tunnel["fragmentation_configured"] is True
    assert tunnel["extended_authentication_configured"] is True
    assert tunnel["lifetime_seconds"] == 86400
    assert tunnel["active_seconds"] == 38157
    assert tunnel["dpd_seconds"] == 0
    child = session["child_sas"]["0x232CB82D"]["0x30767B6E"]
    assert child["ah_hmac"] == "SHA512"
    assert "esp_hmac" not in child


def test_map_column_values(runtime: Muninn) -> None:
    """Keep non-boolean flags and unscaled lifetime units."""
    raw = (_FIXTURES / "show_crypto_map/002_multiple_peers/input.txt").read_text()
    raw = raw.replace("False", "Disabled")
    result = runtime.parse("iosxe", "show crypto map", raw)
    entry = result["maps"]["IPv4"]["ikev2-cryptomap"]["1"]
    assert entry["access_list_ss_dynamic"] == "Disabled"
    assert entry["lifetime_kilobytes"] == 4608000
    assert entry["lifetime_seconds"] == 3600


def test_ipsec_column_values(runtime: Muninn) -> None:
    """Actions and flag sets need not match the common permit case."""
    raw = (
        _FIXTURES / "show_crypto_ipsec_sa/001_multiple_selectors/input.txt"
    ).read_text()
    raw = raw.replace("PERMIT", "DENY").replace("origin_is_acl,", "one,two,")
    result = runtime.parse("iosxe", "show crypto ipsec sa", raw)
    identity = "(0.0.0.0/0.0.0.0/0/0)"
    selector = result["interfaces"]["Tunnel0"]["selectors"][identity][identity]
    assert selector["action"] == "DENY"
    assert selector["flags"] == "one,two"


def test_session_column_values(runtime: Muninn) -> None:
    """Preserve a multiword IKE state on a wrapped endpoint."""
    raw = (_FIXTURES / "show_crypto_session/003_ipv6/input.txt").read_text()
    result = runtime.parse(
        "iosxe", "show crypto session", raw.replace("Active\n", "In progress\n")
    )
    peer = result["sessions"]["2001:DB8:ACAD:1::2"]
    sa = peer["ike_sa"]["2001:DB8:ACAD:1::1"]["500"]["2001:DB8:ACAD:1::2"]["500"]
    assert sa["sa_status"] == "In progress"


def test_nhrp_column_values(runtime: Muninn) -> None:
    """Read the entire mapping type up to the flags label."""
    raw = (_FIXTURES / "show_ip_nhrp/001_static_and_dynamic/input.txt").read_text()
    raw = raw.replace("dynamic,", "dynamic-local,").replace("router nhop rib", "-")
    result = runtime.parse("iosxe", "show ip nhrp", raw)
    entry = result["interfaces"]["Tunnel100"]["100.0.0.2/32"]["100.0.0.2"]
    assert entry["type"] == "dynamic-local"
    assert "flags" not in entry


def test_ikev2_without_key_size(runtime: Muninn) -> None:
    """Keep both a negotiating tunnel and a 3DES tunnel without key sizes."""
    raw = (_FIXTURES / "show_crypto_ikev2_sa/003_ipv6_pqc/input.txt").read_text()
    original = next(line.strip() for line in raw.splitlines() if "Encr:" in line)
    raw = raw.replace(
        original,
        "Encr: Unknown - 0, PRF: Unknown - 0, Hash: None, DH Grp:0, "
        "Auth sign: Unknown - 0, Auth verify: Unknown - 0",
        1,
    ).replace("AES-CBC, keysize: 256", "3DES")
    tunnels = runtime.parse("iosxe", "show crypto ikev2 sa", raw)["vrfs"]["default"][
        "IPv6"
    ]
    assert tunnels["1"]["encryption"] == tunnels["1"]["prf"] == "Unknown - 0"
    assert tunnels["1"]["dh_group"] == 0
    assert "hash" not in tunnels["1"]
    assert tunnels["2"]["encryption"] == "3DES"
    assert all("key_size" not in tunnel for tunnel in tunnels.values())
