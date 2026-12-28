"""Check IOS-XE NHRP and IKE variations using captured rows."""

from pathlib import Path

import pytest

from muninn.exceptions import ParseError, ParserNotFoundError
from muninn.runtime import Muninn


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show nhrp stats",
        "show ip nhrp stats tunnel 100",
    ],
)
def test_event_errors(runtime: Muninn, command: str) -> None:
    """Distinguish errors from the counter and retain both event columns."""
    text = _capture("show_nhrp_stats_tunnel100/001_filtered").split("\n", 1)[1]
    result = runtime.parse("iosxe", command, text.replace("19[0]", "19[3]"))
    events = result["sections"]["Tunnel Protection Stats"]["R"]
    assert events["UP"] == {"count": 44, "errors": 0}
    assert events["Down"] == {"count": 19, "errors": 3}


@pytest.mark.parametrize(
    ("case", "old", "new"),
    [
        ("show_ip_nhrp_stats/001_tunnels", "152[0]", "bad[0]"),
        ("show_ip_nhrp_nhs/001_tunnels", "172.16.0.1", "100.0.0.100"),
        ("show_ip_nhrp_summary/002_remote", "0 nho", "bad nho"),
        ("show_crypto_isakmp_sa_detail/001_ipv4", "SW:12493", "SW:bad"),
        ("show_crypto_ikev2_proposal/001_basic", "Group 21", "Group bad"),
        (
            "show_crypto_ikev2_policy/001_policies",
            "policy : ikev2policy",
            "policy : default",
        ),
        ("show_crypto_ikev2_count/001_active", "125 Deleted", "bad Deleted"),
        (
            "show_crypto_ikev2_stats_timeout/001_retransmissions",
            "AUTH TIMER",
            "EXT SERVICE TIMER",
        ),
    ],
)
def test_bad_row(runtime: Muninn, case: str, old: str, new: str) -> None:
    """A malformed or duplicate row must identify the offending input."""
    command = case.split("/")[0].replace("_", " ")
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", command, _capture(case).replace(old, new, 1))
    assert new in str(exc.value)


def test_nhs_tunnel(runtime: Muninn) -> None:
    """Accept a new flag and expand an abbreviated interface name."""
    text = _capture("show_ip_nhrp_nhs/001_tunnels")
    text = text.replace("Tunnel100:", "Tu100:").replace(" RE ", " W ")
    result = runtime.parse("iosxe", "show ip nhrp nhs tunnel 100", text)
    assert result["interfaces"]["Tunnel100"]["100.0.0.100"]["flags"] == "W"


def test_idle_ipv6_sa(runtime: Muninn) -> None:
    """IPv6 rows can follow an empty IPv4 section without a column heading."""
    text = _capture("show_crypto_isakmp_sa_detail/001_ipv4")
    row = next(line for line in text.splitlines() if line.startswith("29493"))
    row = row.replace("100.0.10.2", "2001:db8::1").replace(
        "100.12.134.2", "2001:db8::2"
    )
    row = row.replace("2001:db8::1", "2001:db8:abcd:1:2:3:4:5\n")
    row = row.replace("ACTIVE", "IDLE").replace("16 ", "- ")
    headings = [line for line in text.splitlines() if line.startswith("IPv")]
    engine = next(line for line in text.splitlines() if "SW:12493" in line)
    output = "\n".join([*headings, row, engine.replace("SW:12493", "????")])
    result = runtime.parse("iosxe", "show crypto isakmp sa detail", output)
    assert result["ipv4_sa"] == {}
    sa = result["ipv6_sa"]["connections"]["29493"]
    assert sa["status"] == "IDLE"
    assert {"engine_id", "conn_id", "dh_group"}.isdisjoint(sa)


def test_partial_profile(runtime: Muninn) -> None:
    """A profile can omit timer settings and unconfigured references."""
    text = _capture("show_crypto_ikev2_profile_ikev2_prof/001_address")
    text = text.split(" DPD:")[0].replace("ikev2_key", "N/A")
    result = runtime.parse("iosxe", "show crypto ikev2 profile ikev2_prof", text)
    profile = result["profiles"]["ikev2_prof"]
    assert {"dpd", "keyring", "nat_keepalive"}.isdisjoint(profile)
    assert profile["lifetime_seconds"] == 86400


@pytest.mark.parametrize(
    "case",
    [
        "show_crypto_ikev2_count/001_active",
        "show_crypto_ikev2_policy/001_policies",
        "show_crypto_ikev2_profile_ikev2_prof/001_address",
        "show_crypto_ikev2_proposal/001_basic",
        "show_crypto_ikev2_stats_timeout/001_retransmissions",
        "show_crypto_isakmp_sa_detail/001_ipv4",
        "show_ip_nhrp_nhs_detail/001_pending",
        "show_ip_nhrp_stats/001_tunnels",
        "show_ip_nhrp_summary/002_remote",
    ],
)
def test_session_boundaries(runtime: Muninn, case: str) -> None:
    """Only the outer command echo and prompt may be removed."""
    text = _capture(case)
    command = case.split("/")[0].replace("_", " ")
    if text.startswith("show "):
        command, text = text.split("\n", 1)
    transcript = f"edge-1# {command}\n{text}\nedge-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, transcript) == runtime.parse(
        "iosxe", command, text
    )
    with pytest.raises(ParseError, match="garbage row"):
        runtime.parse("iosxe", command, text + "\ngarbage row\nedge-1#")


def test_ipv6_stats_detail_not_registered(runtime: Muninn) -> None:
    """The IPv6 stats captures do not show the detail form."""
    text = _capture("show_ip_nhrp_stats/001_tunnels")
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", "show ipv6 nhrp stats detail", text)


def test_sparse_associations(runtime: Muninn) -> None:
    """Blank hash and capabilities must not shift the VRF or status."""
    text = _capture("show_crypto_isakmp_sa_detail/001_ipv4")
    text = text.replace("100.12.134.2", "10.1.0.4").replace("ACTIVE", "NEGOTIATING")
    text = text.replace("sha", "   ").replace(" D  ", "").replace("SW:12493", "SW:-")
    result = runtime.parse("iosxe", "show crypto isakmp sa detail", text)["ipv4_sa"]
    for sa in (result["vrfs"]["RED"]["29609"], result["connections"]["29493"]):
        assert (sa["status"], sa["auth"], sa["dh_group"]) == ("NEGOTIATING", "psk", 16)
        assert {"hash", "capabilities"}.isdisjoint(sa)
    assert result["connections"]["29493"]["engine_id"] == "SW"
    assert "conn_id" not in result["connections"]["29493"]


def test_wrapped_vrf(runtime: Muninn) -> None:
    """A second VRF can reuse the C-id and wrap before the status."""
    text = _capture("show_crypto_isakmp_sa_detail/001_ipv4")
    row = next(line for line in text.splitlines() if line.startswith("29609"))
    name = "customer-west-transport"
    duplicate = row.replace("RED", name + "\n").replace("ACTIVE", "PENDING")
    text = text.replace(row, duplicate + "\n" + row)
    vrfs = runtime.parse("iosxe", "show crypto isakmp sa detail", text)["ipv4_sa"][
        "vrfs"
    ]
    assert vrfs[name]["29609"]["status"] == "PENDING"
    assert vrfs["RED"]["29609"]["status"] == "ACTIVE"


def test_nhs_placeholders(runtime: Muninn) -> None:
    """Keep reported NHS counters when other values are missing."""
    text = _capture("show_ip_nhrp_nhs_detail/001_pending").replace(" E NBMA", " NBMA")
    text = text.replace("priority = 0", "priority = -").replace(
        "req-sent 0", "req-sent N/A"
    )
    text = text.replace("cluster = 0", "cluster =")
    text = text.replace("ID: 94", "ID: --").replace("Ret 64", "Ret unknown")
    result = runtime.parse("iosxe", "show ip nhrp nhs detail", text)
    server = result["interfaces"]["Tunnel0"]["111.0.0.100"]
    assert {
        "flags",
        "priority",
        "cluster",
        "requests_sent",
        "current_request_id",
    }.isdisjoint(server)
    assert server["requests_failed"] == 0
    assert "ret" not in result["pending_registration_requests"]["57"]


def test_adjacent_event_columns(runtime: Muninn) -> None:
    """Allow a large counter to fill the gap between events."""
    text = _capture("show_ip_nhrp_stats/001_tunnels").replace("252[0]  [", "123456[][")
    result = runtime.parse(
        "iosxe", "show ip nhrp stats", text.replace("152[0]", "-[2]")
    )
    events = result["interfaces"]["Tunnel100"]["sections"]["Tunnel Stats"]["S"]
    assert events["End Point Addition"] == {"count": 123456}
    assert events["End Point Deletion"] == {"errors": 2}


def test_partial_summary(runtime: Muninn) -> None:
    """Missing remote counters leave the local breakdown intact."""
    text = _capture("show_ip_nhrp_summary/002_remote").replace("1 nhop", "- nhop")
    result = runtime.parse("iosxe", "show ip nhrp summary", text.replace("0 bgp", ""))
    assert {"nhop", "bgp"}.isdisjoint(result["remote"])
    assert result["remote"]["bfd"] == result["local"]["lfib"] == 0


def test_partial_counts(runtime: Muninn) -> None:
    """Retain a reported zero after omitted SA counts."""
    text = _capture("show_crypto_ikev2_count/001_active").replace(
        "126 Created", "-- Created"
    )
    result = runtime.parse(
        "iosxe", "show crypto ikev2 count", text.replace("125 Deleted SAs", "")
    )
    assert {"created_sas", "deleted_sas"}.isdisjoint(result)
    assert result["marked_for_deletion_sas"] == 0


def test_missing_timeout_counts(runtime: Muninn) -> None:
    """Omit unavailable timer counts while preserving explicit zeros."""
    text = _capture("show_crypto_ikev2_stats_timeout/001_retransmissions")
    text = text.replace("7736", "N/A").replace("0\n", "\n", 1)
    counts = runtime.parse("iosxe", "show crypto ikev2 stats timeout", text)[
        "timed_out"
    ]
    assert counts == {"AUTH TIMER": 0, "DPD MAX RETRANS TIMER": 0}


def test_partial_dpd(runtime: Muninn) -> None:
    """Retain the retry interval when other profile timers are unset."""
    text = _capture("show_crypto_ikev2_profile_ikev2_prof/001_address")
    text = text.replace("86400 seconds", "N/A").replace("interval 10", "interval --")
    result = runtime.parse("iosxe", "show crypto ikev2 profile ikev2_prof", text)
    profile = result["profiles"]["ikev2_prof"]
    assert "lifetime_seconds" not in profile
    assert profile["dpd"] == {"retry_interval": 2, "mode": "periodic"}


@pytest.mark.parametrize(
    ("case", "old", "new"),
    [
        (
            "show_crypto_ikev2_policy/001_policies",
            "Proposal    : default",
            "Proposal : --\n      Proposal : default",
        ),
        (
            "show_crypto_ikev2_proposal/001_basic",
            " DH_GROUP_521",
            "\n     DH_GROUP_521",
        ),
    ],
)
def test_proposal_continuations(runtime: Muninn, case: str, old: str, new: str) -> None:
    """Keep later proposals and wrapped groups in the original order."""
    command = case.split("/")[0].replace("_", " ")
    text = _capture(case)
    assert runtime.parse("iosxe", command, text.replace(old, new)) == runtime.parse(
        "iosxe", command, text
    )


def test_missing_group_number(runtime: Muninn) -> None:
    """Keep the group description and its position when its number is absent."""
    text = _capture("show_crypto_ikev2_proposal/001_basic").replace(
        "Group 21", "Group N/A"
    )
    proposals = runtime.parse("iosxe", "show crypto ikev2 proposal", text)["proposals"]
    assert proposals["default"]["dh_groups"][2] == "DH_GROUP_521_ECP"
