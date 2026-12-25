"""Check IOS-XE authentication output variants against captured rows."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(command: str) -> str:
    return next((_ROOT / command.replace(" ", "_")).glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "prefix"),
    [
        ("show dot1x all summary", "Gi0/1"),
        ("show dot1x all statistics", "RxReq"),
        ("show mab all summary", "Gi1/0/5"),
        ("show mab all details", "My Client MAC"),
        ("show access-session info", "Gi2/0/7"),
        ("show access-session brief", "Gi1/0/23"),
        ("show aaa method-lists all", "name=default"),
        ("show aaa method-lists all", "name= local-list"),
        ("show aaa method-lists all", "name= Permanent None valid=TRUE id=0 Action"),
        ("show aaa sessions", "Session Id:"),
        ("show radius server-group all", "Server("),
        ("show aaa cache group radiusGroup all", "MAC ADDR:"),
        ("show device-sensor cache all", "DHCP"),
    ],
)
def test_bad_row(runtime: Muninn, command: str, prefix: str) -> None:
    """Reject an unreadable row and a repeated key in the middle of a report."""
    text = _capture(command)
    row = next(line for line in text.splitlines() if line.strip().startswith(prefix))
    for extra, message in [("bad row", "bad row"), (row, "Duplicate")]:
        with pytest.raises(ParseError, match=message):
            runtime.parse("iosxe", command, text.replace(row, row + "\n" + extra, 1))


def test_mab_down(runtime: Muninn) -> None:
    """A client can lose its session and report a new state."""
    text = (
        _capture("show mab all details")
        .replace("My Session ID = 000000000000000C82FA130E\n", "")
        .replace("TERMINATE", "Down")
        .replace("SUCCESS", "N/A")
    )
    result = runtime.parse("iosxe", "show mab all details", text)
    assert result["interfaces"]["GigabitEthernet2/0/2"]["clients"][
        "0000.0001.0003"
    ] == {"mab_sm_state": "Down"}


def test_switch(runtime: Muninn) -> None:
    """The switch selector in the command echo is independent of session fields."""
    command = "show access-session info switch standby r0"
    text = _capture("show access-session info").replace(
        "show access-session info", command
    )
    result = runtime.parse("iosxe", command, text)
    assert result["session_count"] == 33


_RADIUS = "show aaa dead-criteria radius 11.19.12.66 auth-port 1645 acct-port 1646"


def test_radius_statistics_absent(runtime: Muninn) -> None:
    """Keep server details if the statistics section is absent."""
    text = _capture(_RADIUS)
    output = text.split("\n", 1)[1].split("Statistics Gathered")[0]
    output = output.replace("10s", "N/A").replace(": 5", ": never")
    output = output.replace("Address   : 11.19.12.66", "Address   : -")
    result = runtime.parse("iosxe", _RADIUS, output)
    assert "address" not in result["server"]
    assert result["server"]["auth_port"] == 1645
    assert result["dead_criteria"]["configured_timeout"] == "never"
    assert "statistics" not in result
    assert "dead_detect_time_seconds" not in result["dead_criteria"]


def test_sensor_continuation(runtime: Muninn) -> None:
    """Report a damaged hex octet even on a wrapped row."""
    command = "show device-sensor cache mac c89c.1db5.c516"
    text = _capture(command).replace("79 73 74", "79 XX 74")
    with pytest.raises(ParseError, match="79 XX 74"):
        runtime.parse("iosxe", command, text)


@pytest.mark.parametrize(
    ("command", "fixture"),
    [
        ("show aaa dead-criteria radius 11.19.12.66", _RADIUS),
        ("show aaa dead-criteria radius server-name branch", _RADIUS),
        ("show aaa method-lists invalid", "show aaa method-lists all"),
    ],
)
def test_unproven_forms(runtime: Muninn, command: str, fixture: str) -> None:
    """Reject selectors unsupported by the CLI captures."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command, _capture(fixture))


@pytest.mark.parametrize("kind", ["authentication", "authorization", "accounting"])
def test_released_method_lists(runtime: Muninn, kind: str) -> None:
    """Single-service commands retain the released parser's tolerance and IDs."""
    command = f"show aaa method-lists {kind}"
    folder = _ROOT.parent / "ios" / command.replace(" ", "_") / "010_iosv"
    text = (folder / "input.txt").read_text()
    expected = json.loads((folder / "expected.json").read_text())
    for os in ("ios", "iosxe"):
        assert runtime.parse(os, command, text + "\nunrecognized line") == expected


def test_combined_method_lists(runtime: Muninn) -> None:
    """Keep the printed list ID and scope state and placeholders to each service."""
    command = "show aaa method-lists all"
    text = _capture(command).replace("id=97000002", "id=N/A").replace("ALIVE", "Idle")
    text = text.replace("SERVER_GROUP  private_sg-0", "SERVER_GROUP\nprivate_sg-0")
    result = runtime.parse("iosxe", command, text)
    queues = result["authen"]["queues"]
    private = queues["AAA_ML_AUTHEN_DOT1X"]["lists"]["pvt_authen_0"]
    assert "id" not in private
    assert private["methods"] == ["SERVER_GROUP", "private_sg-0"]
    assert result["author"]["configured"]["AAA_ML_AUTHOR_SHELL"]["default"]["id"] == 0
    assert result["acct"]["permanent_lists"]["Permanent None"]["state"] == "Idle"


@pytest.mark.parametrize(
    "command",
    ["show dot1x all count", "show aaa sessions", "show device-sensor cache all"],
)
def test_prompt(runtime: Muninn, command: str) -> None:
    """Strip only the surrounding command and prompt on CRLF output."""
    text = _capture(command)
    body = text.removeprefix("sh aaa sessions \n")
    wrapped = f"sw-1#{command}\n{body}\nsw-1>".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, text
    )


@pytest.mark.parametrize(
    ("command", "port", "status", "mac"),
    [
        ("show dot1x all summary", "Gi0/1", "UNAUTHORIZED", "fa16.3eff.4f27"),
        ("show mab all summary", "Gi1/0/5", "SUCCESS", "0005.0000.0001"),
    ],
)
def test_wrapped_port_blank_status(
    runtime: Muninn, command: str, port: str, status: str, mac: str
) -> None:
    """Keep a client with a wrapped interface and no last column."""
    name = "TenGigabitEthernet1/0/12"
    text = _capture(command).replace(port, name + "\n", 1).replace(status, "", 1)
    row = runtime.parse("iosxe", command, text)["interfaces"][name]
    assert row.get("AUTH", row)[mac] == {}


@pytest.mark.parametrize(
    ("value", "field"),
    [
        ("1001", "vlan"),
        ("101.100.100.110", "ipv4"),
        ("WA_Dot1xMabWa_conc..", "policy"),
        ("d:OK", "authc"),
        ("AZ: SA-", "authz"),
        ("X", "fg"),
        ("6858s", "uptime_seconds"),
    ],
)
def test_blank_column(runtime: Muninn, value: str, field: str) -> None:
    """Blanking one column must leave every other value unchanged."""
    table = "info" if field in {"vlan", "ipv4", "policy"} else "brief"
    command = f"show access-session {table}"
    text = _capture(command)
    expected = runtime.parse("iosxe", command, text)
    port = next(iter(expected["sessions"].values()))
    del next(iter(port.values()))[field]
    assert (
        runtime.parse("iosxe", command, text.replace(value, " " * len(value), 1))
        == expected
    )
    if field == "fg":
        assert runtime.parse("iosxe", command, text.replace(value, "", 1)) == expected


def test_missing_radius_values(runtime: Muninn) -> None:
    """Omit unavailable counters, ports, and flags in just one group."""
    command = "show radius server-group all"
    text = (
        _capture(command)
        .replace("1812,1813", "-,--", 1)
        .replace("Author: 0", "Author: N/A", 1)
        .replace("Memlocks = 1", "Memlocks = -", 1)
        .replace("Keywrap enabled: FALSE", "Keywrap enabled: --", 1)
    )
    groups = runtime.parse("iosxe", command, text)["server_groups"]
    assert "memlocks" not in groups["radius"]
    assert groups["radius"]["servers"]["mgmt-rad"] == {
        "address": "10.106.26.213",
        "transactions": {"authen": 0, "acct": 0},
        "server_auto_test_enabled": False,
    }
    assert groups["radius-1"]["servers"]["mgmt-rad"]["transactions"]["acct"] == 4


def test_missing_sensor_length(runtime: Muninn) -> None:
    """Keep wrapped hex and text columns aligned with no length."""
    command = "show device-sensor cache mac c89c.1db5.c516"
    text = (
        _capture(command)
        .replace(" 38 ", " - ", 1)
        .replace("class-identifier", "x" * 40)
    )
    port = runtime.parse("iosxe", command, text)["interfaces"]["GigabitEthernet2/0/13"]
    option = port["c89c.1db5.c516"]["protocols"]["DHCP"]["60"]
    assert option["name"] == "x" * 40
    assert "length" not in option
    assert option["text"].endswith("CP-6961")


def test_iosd_only(runtime: Muninn) -> None:
    """Keep the empty IOSD lookup when no SMD section is printed."""
    command = "show aaa cache group radiusGroup all"
    text = _capture(command).split("SMD AAA")[0]
    assert runtime.parse("iosxe", command, text) == {
        "iosd": {"profile_db": "radiusGroup", "entries": {}}
    }


def test_duplicate_missing_counter(runtime: Muninn) -> None:
    """A placeholder still counts as a printed counter."""
    command = "show dot1x all statistics"
    text = _capture(command).replace("RxReq =", "RxReq = - RxReq =")
    with pytest.raises(ParseError, match="Duplicate counter"):
        runtime.parse("iosxe", command, text)


def test_conflicting_radius_group(runtime: Muninn) -> None:
    """Do not discard a conflicting group named in the RADIUS message."""
    text = _capture(_RADIUS).replace("Using radius", "Using branch")
    with pytest.raises(ParseError, match="Server Group  : radius"):
        runtime.parse("iosxe", _RADIUS, text)


def test_dot1x_missing_pae(runtime: Muninn) -> None:
    """An interface without a PAE must not become a role on the previous port."""
    command = "show dot1x all summary"
    text = _capture(command).replace("                SUPP", "Gi0/2               ")
    with pytest.raises(ParseError, match="Gi0/2"):
        runtime.parse("iosxe", command, text)


def test_unassigned_session(runtime: Muninn) -> None:
    """A blank M:D:S and a multiword placeholder leave the policy in place."""
    command = "show access-session info"
    text = _capture(command).replace("D1x:D:AZ", " " * 8, 1)
    text = text.replace("101.100.100.110", "not set".rjust(15))
    sessions = runtime.parse("iosxe", command, text)["sessions"]
    assert sessions["GigabitEthernet2/0/7"]["0010.9400.0003"] == {
        "vlan": 1001,
        "policy": "WA_Dot1xMabWa_conc..",
        "user_role": "USERABCD",
    }
