"""IOS-XE crypto report and trace edge cases based on the captured CLI output."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_TRACE = "show monitor event-trace crypto "


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("test crypto master-key present", "test master key:"),
        ("show crypto gdoi feature", "3.3.1.1"),
        ("show crypto gdoi gm identifier detail", "TEK Lifetime"),
        ("show crypto gdoi ks identifier detail", "KSSID(s) Assigned"),
        ("show crypto gdoi ks coop identifier", "KSSID Overlap"),
        (_TRACE + "all detail", "-Traceback="),
        (_TRACE + "ipsec event latest", "sa_dest"),
    ],
)
def test_unreadable_row(command: str, marker: str) -> None:
    """Reject a damaged row in the middle of a report."""
    text = _capture(command)
    row = next(line for line in text.splitlines() if marker in line)
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn.parse("iosxe", command, text.replace(row, "unreadable row", 1))


def test_feature_support() -> None:
    """Preserve a new state while omitting a placeholder version."""
    text = _capture("show crypto gdoi feature").replace("1.0.26", "N/A")
    result = Muninn.parse(
        "iosxe", "show crypto gdoi feature pfs", text.replace("Yes", "Pending")
    )
    assert result["groups"]["getvpn1"]["members"]["3.3.1.1"] == {
        "feature_supported": "Pending"
    }


def test_feature_columns() -> None:
    """Keep blank columns, a wrapped address, and multiword support distinct."""
    command = "show crypto gdoi feature"
    address = "2001:db8:abcd:1234:5678:90ab:cdef:1234"
    text = _capture(command).replace("getvpn1", "\ngetvpn1")
    text = text.replace("1.1.1.1", address).replace("Yes", "", 1)
    text = text.replace("3.3.1.1", address + "\n")
    text = text.replace("4.4.1.1          1.0.26", "4.4.1.1                ")
    group = Muninn.parse("iosxe", command, text.replace("Yes", "Not Supported"))[
        "groups"
    ]["getvpn1"]
    assert group["key_servers"][address] == {"version": "1.0.27"}
    assert group["members"][address]["version"] == "1.0.26"
    assert group["members"]["4.4.1.1"] == {"feature_supported": "Not Supported"}


@pytest.mark.parametrize("role", ["gm", "ks", "ks coop"])
def test_brief_identifier_echo(role: str) -> None:
    """Both identifier registrations accept a prompt and a wrapped group name."""
    command = f"show crypto gdoi {role} identifier"
    text = _capture(command)
    wrapped = text.replace("Group bw6000:", "Group\nbw6000:")
    reply = f"R1# {command}\n{wrapped}\nR1#".replace("\n", "\r\n")
    assert Muninn.parse("iosxe", command, reply) == Muninn.parse("iosxe", command, text)


def test_member_vrfs() -> None:
    """Scope identical addresses to their VRF and reject repeats within a VRF."""
    command = "show crypto gdoi gm identifier"
    first = _capture(command).split("GM Sender ID")[1].replace("None", "blue", 1)
    text = "GM Sender ID" + first + first[first.index("Group Member:") :]
    with pytest.raises(ParseError, match="Duplicate.*44.44.44.1"):
        Muninn.parse("iosxe", command, text)
    text = text.replace("       vrf: blue", "\nvrf: red", 1)
    text = text.replace("       vrf: blue", "vrf: blue")
    groups = Muninn.parse("iosxe", command, text)["groups"]
    assert set(groups["bw6000"]["vrfs"]) == {"blue", "red"}


def test_down_peer() -> None:
    """A down peer can lack allocation details."""
    command = "show crypto gdoi ks coop identifier detail"
    text = _capture(command).partition("16.16.16.1")[0] + "16.16.16.1"
    groups = Muninn.parse("iosxe", command, text.replace("Alive", "Down"))["groups"]
    assert groups["bw6000"]["peers"]["16.16.16.1"] == {
        "ks_role": "Secondary",
        "ks_status": "Down",
    }


def test_trace_pairs() -> None:
    """A missing port or lifetime leaves the other side of the pair intact."""
    command = _TRACE + "ipsec event latest"
    text = _capture(command).replace("4608000/3600", "4608000/N/A")
    text = text.replace("4608000/N/A", "N/A/never", 1)
    events = Muninn.parse("iosxe", command, text.replace(" 0/500,", " N/A/500,"))[
        "events"
    ]
    assert events[0]["sa_lifetime_seconds"] == "never"
    assert "sa_lifetime_k" not in events[0]
    assert events[2]["sa_lifetime_k"] == 4608000
    assert "sa_lifetime_seconds" not in events[2]
    assert events[9]["remote_port"] == 500
    assert "local_port" not in events[9]


def test_partial_ike_event() -> None:
    """Keep a lone local endpoint and omit a multiword session placeholder."""
    command = _TRACE + "ikev2 event all"
    text = _capture(command).replace(
        "SESSION ID:1 Remote: 30.1.1.2/500", "SESSION ID:not set"
    )
    event = Muninn.parse("iosxe", command, text)["events"][0]
    assert "session_id" not in event
    assert event["local_address"] == "30.1.1.1"
    assert event["message"].startswith("Sending DELETE")


def test_malformed_endpoint() -> None:
    """Do not swallow a broken IKE endpoint as free text."""
    command = _TRACE + "ikev2 event all"
    text = _capture(command).replace(" Remote: 30.1.1.2/500", "  Remote: broken", 1)
    with pytest.raises(ParseError, match="Remote: broken"):
        Muninn.parse("iosxe", command, text)


def test_invalid_pki_continuation() -> None:
    """Identify the bad continuation after an empty trustpoint message."""
    text = _capture(_TRACE + "pki error all").replace(
        "HTTP Server is disabled.", "\nunreadable row", 1
    )
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn.parse("iosxe", _TRACE + "pki event all", text)


@pytest.mark.parametrize(
    ("source", "variant"),
    [
        ("merged back 20 detail", "merged all detail"),
        ("ipsec event latest", "ipsec event back 2:15"),
        ("pki error all", "pki event all"),
    ],
)
def test_trace_variants(source: str, variant: str) -> None:
    """Arguments and command echoes do not change the trace format."""
    text = _capture(_TRACE + source)
    body = text.removeprefix(_TRACE + source).lstrip()
    assert Muninn.parse(
        "iosxe", _TRACE + variant, f"R1#{_TRACE}{variant}\n{body}"
    ) == Muninn.parse("iosxe", _TRACE + source, text)


@pytest.mark.parametrize(
    "variant",
    ["from-boot 00:05:00", "merged all", "merged back 20", "ipsec event back 2"],
)
def test_unproven_trace_forms(variant: str) -> None:
    """An edited echo cannot establish another command form."""
    body = _capture(_TRACE + "merged back 20 detail").partition("\n")[2]
    with pytest.raises(ParserNotFoundError):
        Muninn.parse("iosxe", _TRACE + variant, f"{_TRACE}{variant}\n{body}")
