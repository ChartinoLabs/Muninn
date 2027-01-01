"""Boundaries in IOS-XE group, policy, and prefix-list reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str, case: str) -> str:
    folder = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(folder.glob(f"{case}*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show crypto gdoi", "003"),
        ("show crypto gdoi", "004"),
        ("show crypto gdoi gm acl", "001"),
        ("show crypto isakmp key", "002"),
        ("show standby internal", "001_basic"),
        ("show policy-map", "004"),
        ("show policy-map", "005"),
        ("show ipv6 prefix-list", "001"),
    ],
)
def test_interleaved_diagnostics(command: str, case: str) -> None:
    """Unrelated fields must not end a section or change the active keyring."""
    raw = _capture(command, case)
    noisy = raw.replace("\n", "\n  Supplementary information\n  New field: 7\n")
    assert Muninn.parse("iosxe", command, noisy) == Muninn.parse("iosxe", command, raw)


@pytest.mark.parametrize(
    ("command", "case", "old", "new"),
    [
        ("show crypto gdoi", "003", "43128 secs", "broken secs"),
        ("show crypto gdoi", "004", "3264 sec", "broken sec"),
        (
            "show crypto gdoi gm acl",
            "001",
            "deny udp host 10.50.0.11 eq 848 any eq 848",
            "broken",
        ),
        (
            "show crypto gdoi gm acl",
            "001",
            "permit ip 10.130.0.0 0.0.0.255 10.140.0.0 0.0.0.255",
            "broken",
        ),
        ("show policy-map", "005", "30 (%)", "broken (%)"),
        ("show policy-map", "005", "bc 31250", "bc broken"),
        ("show ipv6 prefix-list", "001", "ge 48", "ge broken"),
        ("show ipv6 prefix-list", "001", "2001:DB8::/32", "broken"),
        ("show ipv6 prefix-list", "001", "2001:DB8::/32", "broken/32"),
        ("show crypto gdoi gm acl", "001", "permit ip", "broken ip"),
    ],
)
def test_invalid_value(command: str, case: str, old: str, new: str) -> None:
    """Identify the row with the unreadable value."""
    with pytest.raises(ParseError, match="broken"):
        Muninn.parse("iosxe", command, _capture(command, case).replace(old, new, 1))


def test_repeated_sa_number() -> None:
    """Each SA owns its timers, even when the group has several SAs."""
    command = "show crypto gdoi"
    raw = _capture(command, "003")
    start = raw.index("IPSec SA Number")
    stop = raw.index("Group Server list")
    sa = raw[start:stop].replace("3529 secs", "never")
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, raw[:stop] + sa + raw[stop:])
    text = raw[:stop] + sa.replace(": 1\n", ": 2\n", 1) + raw[stop:]
    group = Muninn.parse("iosxe", command, text)["groups"]["CAP-GDOI"]
    assert group["ipsec_sas"]["1"]["sa_rekey"]["remaining_lifetime_seconds"] == 3529
    assert group["ipsec_sas"]["2"]["sa_rekey"]["remaining_lifetime_seconds"] == "never"


def test_local_acl_scope() -> None:
    """The local section can contain its own access rules."""
    command = "show crypto gdoi gm acl"
    raw = _capture(command, "001")
    rule = next(line for line in raw.splitlines() if "access-list" in line)
    text = raw.replace("ACL Configured Locally:", "ACL Configured Locally:\n" + rule)
    group = Muninn.parse("iosxe", command, text)["groups"]["CAP-GDOI"]
    assert group["local_policy"] == " ".join(rule.split()[1:])
    assert len(group["downloaded"]["10.50.0.1"]["policy"].splitlines()) == 2


def test_rekey_before_first_delivery() -> None:
    """Both member displays retain counters after the alternate rekey label."""
    raw = _capture("show crypto gdoi", "004")
    text = raw[raw.index("Group Member Information") : raw.index("Rekeys cumulative")]
    group = Muninn.parse("iosxe", "show crypto gdoi gm", text)["groups"]["CAP-GDOI"]
    member = group["members"]["10.50.0.11"]
    assert member["rekey_received"] == "never"
    assert member["pfs_rekey_received"] == 0


def test_prefix_list_duplicate() -> None:
    """A second entry with the same sequence number would overwrite the first."""
    command = "show ipv6 prefix-list"
    raw = _capture(command, "001")
    with pytest.raises(ParseError, match="Duplicate.*seq 5"):
        Muninn.parse("iosxe", command, raw + raw.splitlines()[-1])


def test_orphan_key() -> None:
    """An IPv6 continuation needs a preceding keyring."""
    command = "show crypto isakmp key"
    raw = _capture(command, "002")
    lines = [row for row in raw.splitlines() if not row.startswith("default ")]
    with pytest.raises(ParseError, match="Missing keyring"):
        Muninn.parse("iosxe", command, "\n".join(lines))


def test_released_prefix_list_rows() -> None:
    """Continue to accept IPv4 entries with annotations and unrelated lines."""
    command = "show ip prefix-list"
    raw = _capture(command, "001")
    text = raw.replace("le 24", "le 24 (hit count: 1)\n   seq information:")
    assert Muninn.parse("iosxe", command, text) == Muninn.parse("iosxe", command, raw)


@pytest.mark.parametrize(
    ("command", "case", "old", "new"),
    [
        ("show ipv6 prefix-list", "001", "CAP-V6: ", "CAP-V6:\n   "),
        ("show crypto gdoi", "003", " (Unicast)", "\n     (Unicast)"),
        ("show crypto gdoi gm acl", "001", ": deny udp", ":\n      deny udp"),
        ("show crypto gdoi gm acl", "001", "0.255 10.140", "0.255\n      10.140"),
        ("show crypto gdoi", "004", "0.255 10.140", "0.255\n      10.140"),
        (
            "show crypto isakmp key",
            "002",
            "  ::",
            "  \n  New field:    7\n             ::",
        ),
    ],
)
def test_wrapped_rows(command: str, case: str, old: str, new: str) -> None:
    """Line breaks and diagnostic labels must leave adjacent values intact."""
    raw = _capture(command, case)
    edited = raw.replace(old, new, 1).replace("\n", "\r\n")
    assert Muninn.parse("iosxe", command, edited) == Muninn.parse("iosxe", command, raw)


def test_wrapped_member_vrf() -> None:
    """A wrapped VRF still distinguishes registrations with identical addresses."""
    command = "show crypto gdoi"
    raw = _capture(command, "004")
    member = raw[raw.index("Group member ") : raw.index("Rekeys cumulative")]
    pair = "".join(
        member.replace("vrf: None", f"\n      vrf: {v}") for v in ("red", "blue")
    )
    group = Muninn.parse("iosxe", command, raw.replace(member, pair))["groups"][
        "CAP-GDOI"
    ]
    assert set(group["member_information"]["vrfs"]) == {"red", "blue"}


@pytest.mark.parametrize("suffix", ["", "\n             "])
def test_keyring_column(suffix: str) -> None:
    """A full or wrapped keyring leaves the IPv4 peer in the second column."""
    command = "show crypto isakmp key"
    raw = _capture(command, "002").replace("CAP-KR-HOST  ", "CAP-KR-HOST01" + suffix)
    keys = Muninn.parse("iosxe", command, raw)["keys"]
    assert keys["CAP-KR-HOST01"]["10.99.0.7"]["preshared_key"] == "MaskedPsk000003"


def test_compact_hostname_key() -> None:
    """Preserve the released parser's compact hostname rows."""
    command = "show crypto isakmp key"
    raw = _capture(command, "002")
    last = raw.strip().splitlines()[-1]
    text = raw.replace(last, " ".join(last.split()).replace("10.99.0.7", "vpn.example"))
    keys = Muninn.parse("iosxe", command, text)["keys"]
    assert keys["CAP-KR-HOST"]["vpn.example"]["preshared_key"] == last.split()[-1]


def test_missing_masks() -> None:
    """Mask placeholders never become part of the key or the peer identifier."""
    command = "show crypto isakmp key"
    raw = _capture(command, "002").replace("[0.0.0.0]", "[--]").replace("/0", "/-")
    ring = Muninn.parse("iosxe", command, raw)["keys"]["default"]
    assert set(ring) == {"0.0.0.0", "::"}
    for peer in ring.values():
        assert "mask" not in peer
        assert peer["preshared_key"] == "MaskedPsk000001"


def test_optional_settings() -> None:
    """A missing ACL or standby configuration must not create a setting."""
    command = "show crypto gdoi"
    raw = _capture(command, "003").replace("access-list CAP-GDOI-ACL", "--")
    group = Muninn.parse("iosxe", command, raw)["groups"]["CAP-GDOI"]
    assert "acl_configured" not in group["ipsec_sas"]["1"]
    command = "show standby internal"
    raw = _capture(command, "002").replace("0000", "--")
    assert "global_config" not in Muninn.parse("iosxe", command, raw)


@pytest.mark.parametrize(
    "action", ["bandwidth 30 (%)", "police cir 1000000 bc 31250", "fair-queue"]
)
def test_duplicate_policy_action(action: str) -> None:
    """Reject repeated actions before they overwrite an earlier value."""
    command = "show policy-map"
    raw = _capture(command, "005").replace(action, f"{action}\n      {action}", 1)
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, raw)


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("KS 10.50.0.1:", "KS :", "server"),
        ("2.50: deny", "2.50 deny", "interface"),
        ("10.140.0.0 0.0.0.255", "", "rule"),
        ("any eq 848", "", "rule"),
    ],
)
def test_incomplete_acl(old: str, new: str, error: str) -> None:
    """Other sections cannot hide incomplete ACLs."""
    command = "show crypto gdoi gm acl"
    raw = _capture(command, "001").replace(old, new, 1)
    with pytest.raises(ParseError, match=error):
        Muninn.parse("iosxe", command, raw)


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("[0.0.0.0]", "[invalid]", "Invalid mask"),
        ("0.0.0.0 ", "        ", "Missing peer"),
        ("MaskedPsk000003", "", "Missing key"),
    ],
)
def test_missing_key_columns(old: str, new: str, error: str) -> None:
    """Keep incomplete columns from shifting a mask into the key or peer."""
    command = "show crypto isakmp key"
    raw = _capture(command, "002").replace(old, new, 1)
    with pytest.raises(ParseError, match=error):
        Muninn.parse("iosxe", command, raw)
