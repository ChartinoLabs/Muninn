"""Exercise IOS-XE session, CISP, dot1x, and template edge cases."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = command.replace(" ", "_").replace("/", "_")
    root = Path(__file__).parent / "iosxe" / directory
    return next(root.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "token"),
    [
        ("show access-session interface Te3/0/1", "50f7.222b.f673"),
        ("show access-session interface Te3/0/1", "dot1xSup"),
        ("show access-session database interface Gi2/0/3 details", "AAA UID"),
        ("show access-session mac 000c.2911.69b9 details", "URL Redirect ACL"),
        ("show authentication sessions mac 34db.fde5.34ab details", "Authc Success"),
        ("show cisp clients", "0c75.bdc7.e8c3"),
        ("show cisp registrations", "802.1x Sup"),
        ("show dot1x interface FortyGigabitEthernet1/1/1 statistics", "RxReq"),
        ("show template brief", "my-test1"),
        ("show template interface source user all", "switchport access vlan"),
        ("show cisp interface Gi1/6", "Peer Mode"),
        ("show service-template", "DEFAULT_CRITICAL_DATA_TEMPLATE"),
        ("show template service source user all", "Inactivity-Timer"),
        ("show template test", "Twe1/0/5"),
        ("show template interface binding target Gi1/0/1", "child-stat"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, token: str) -> None:
    """A damaged row must be identified even if other entries parse."""
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if token in line)
    with pytest.raises(ParseError, match="BROKEN"):
        runtime.parse("iosxe", command, raw.replace(row, "BROKEN", 1))


def test_method_state(runtime: Muninn) -> None:
    """Accept a new multiword method state on an unauthorized session."""
    command = "show access-session mac 000c.2911.69b9 details"
    raw = _capture(command).replace("Running", "Link Down")
    result = runtime.parse("iosxe", command, raw)
    session = result["GigabitEthernet2/0/24"]["910C140B000000258F543887"]
    assert session["methods"]["webauth"]["state"] == "Link Down"
    assert "domain" not in session


def test_duplicate_session(runtime: Muninn) -> None:
    """A second session row must never replace the first silently."""
    command = "show authentication sessions switch active R0"
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if "001a.a136.c68a" in line)
    with pytest.raises(ParseError, match="001a.a136.c68a"):
        runtime.parse("iosxe", command, raw.replace(row, f"{row}\n{row}"))


def test_client_vlans(runtime: Muninn) -> None:
    """A MAC can occur on two VLANs, but a repeated key is an error."""
    command = "show cisp clients"
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if "0c75.bdc7.e8c3" in line)
    result = runtime.parse("iosxe", command, raw + "\n" + row.replace("20", "30"))
    assert set(result["clients"]["Supplicant"]["0c75.bdc7.e8c3"]) == {"20", "30"}
    with pytest.raises(ParseError, match="0c75.bdc7.e8c3"):
        runtime.parse("iosxe", command, raw + "\n" + row)


def test_no_pipe(runtime: Muninn) -> None:
    """Template names cannot swallow a filter."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse(
            "iosxe", "show template test | include User", _capture("show template test")
        )


@pytest.mark.parametrize(
    "command",
    [
        "show access-session database interface Gi2/0/3 details",
        "show authentication sessions switch active R0",
        "show cisp clients",
        "show cisp interface Gi1/6",
        "show cisp registrations",
        "show service-template",
        "show template",
        "show template brief",
        "show template interface source user all",
        "show template service source user all",
    ],
)
def test_session_and_template_prompts(runtime: Muninn, command: str) -> None:
    """A command echo and final prompt are outside the report."""
    raw = _capture(command)
    body = raw.removeprefix("#show service-template").strip()
    framed = f"edge-1# {command}\n{body}\nedge-1#".replace("\n", "\r\n")
    assert runtime.parse("iosxe", command, framed) == runtime.parse(
        "iosxe", command, raw
    )


@pytest.mark.parametrize(
    "command",
    ["show authentication sessions", "show access-session interface Gi1/0/24 details"],
)
def test_released_output(runtime: Muninn, command: str) -> None:
    """Keep reported Unknown values and tolerate unrecognized legacy lines."""
    raw = _capture(command)
    parsed = runtime.parse("iosxe", command, raw + "\nadditional CLI text")
    if "sessions" in parsed:
        assert len(parsed["sessions"]) == 3
    else:
        entry = parsed["GigabitEthernet1/0/24"]["0000000000000032E325469F"]
        assert entry["domain"] == "UNKNOWN"
        assert entry["ipv4_address"] == entry["acct_session_id"] == "Unknown"


def test_sparse_sessions(runtime: Muninn) -> None:
    """A blank method or status cannot move a domain, flag, or session ID."""
    command = "show authentication sessions switch active R0"
    raw = _capture(command).replace("dot1x   VOICE   Auth", "        VOICE   Idle")
    raw = raw.replace("Auth        2300130B0000002CBD0A520E", "       Q")
    raw = raw.replace("Gi2/0/3 ", "FortyGigabitEthernet2/0/3\n ", 1)
    result = runtime.parse("iosxe", command, raw.replace("count = 2", "count = --"))
    assert "session_count" not in result
    assert result["sessions"]["FortyGigabitEthernet2/0/3"]["001a.a136.c68a"] == {
        "domain": "VOICE",
        "status": "Idle",
        "session_id": "2300130B0000002ABD0A2AF1",
    }
    assert result["sessions"]["GigabitEthernet2/0/3"]["0055.6677.8855"] == {
        "method": "dot1x",
        "domain": "DATA",
        "fg": "Q",
    }


def test_method_priority(runtime: Muninn) -> None:
    """Keep a runnable method with a missing handle."""
    command = "show access-session interface Te3/0/1"
    raw = _capture(command).replace("13         5", "--         5")
    assert runtime.parse("iosxe", command, raw)["runnable_methods"]["dot1xSup"] == {
        "priority": 5
    }


def test_filtered_blocks(runtime: Muninn) -> None:
    """Separate two sessions on the same port with CRLF and a padded divider."""
    command = "show access-session mac 000e.83e5.3398 details"
    raw = _capture(command)
    second = (
        raw.replace("BB64DB50", "BB64DB51")
        .replace("82s", "--")
        .replace("135 sec", "N/A sec")
        .replace("Vlan: 194", "Vlan: --")
    )
    joined = f"{raw}\n   -------------------  \n{second}".replace("\n", "\r\n")
    first, last = runtime.parse("iosxe", command, joined)[
        "GigabitEthernet1/0/12"
    ].values()
    assert first["session_timeout_remaining"] == 82
    assert last["session_timeout"] == 135
    assert (
        not {
            "session_timeout_remaining",
            "server_policy_vlan",
            "server_policy_session_timeout",
        }
        & last.keys()
    )


def test_priority_placeholder(runtime: Muninn) -> None:
    """An unavailable priority leaves the template name intact."""
    command = "show authentication sessions mac 34db.fde5.34ab details"
    raw = _capture(command).replace("priority 150", "priority N/A")
    entry = runtime.parse("iosxe", command, raw)["GigabitEthernet3/0/3"][
        "41186A0A000000F43F4FBBBE"
    ]
    assert "local_policy_priority" not in entry
    assert entry["local_policy_template"] == "DEFAULT_LINKSEC_POLICY_SHOULD_SECURE"


def test_missing_client_interface(runtime: Muninn) -> None:
    """The client and VLAN survive a blank final column."""
    command = "show cisp clients"
    raw = _capture(command).replace("Gi1/6", "")
    clients = runtime.parse("iosxe", command, raw)["clients"]["Supplicant"]
    assert clients["0c75.bdc7.e8c3"] == {"20": {}}


def test_counter_placeholder(runtime: Muninn) -> None:
    """A two-word placeholder ends before the next dot1x counter."""
    command = "show dot1x interface FortyGigabitEthernet1/1/1 statistics"
    raw = _capture(command).replace("RxStart = 0", "RxStart = not set")
    stats = runtime.parse("iosxe", command, raw)["interfaces"][
        "FortyGigabitEthernet1/1/1"
    ]["Authenticator"]
    assert "rx_start" not in stats
    assert stats["rx_logoff"] == 0


@pytest.mark.parametrize("separator", ["", "\n" + " " * 49])
def test_template_columns(runtime: Muninn, separator: str) -> None:
    """Read full and wrapped names, a blank source, and an absent service table."""
    command = "show template brief"
    raw = _capture(command).split("Service Templates")[0]
    name = "A" * 49
    raw = raw.replace("my-test1".ljust(49), name + separator)
    raw = raw.replace("Built-in          No", "                  Pending", 1)
    result = runtime.parse("iosxe", command, raw)
    assert "service_templates" not in result
    assert result["interface_templates"][name] == {
        "source": "User",
        "bound_to_interface": True,
    }
    assert result["interface_templates"]["AP_INTERFACE_TEMPLATE"] == {
        "bound_to_interface": "Pending"
    }


def test_sparse_template_binding(runtime: Muninn) -> None:
    """Omit a blank binding source without changing the template name."""
    command = "show template binding target GigabitEthernet1/0/11"
    raw = _capture(command).replace("User", "    ", 1).replace("static ", "       ")
    tables = runtime.parse("iosxe", command, raw)["interfaces"]["GigabitEthernet1/0/11"]
    assert tables["interface_templates"]["cts_dot1x"] == {"method": "dynamic"}
    assert tables["interface_templates"]["static_template_dot1x"] == {"source": "User"}


def test_policy_descriptions(runtime: Muninn) -> None:
    """Separate wrapped descriptions from a preceding empty description."""
    command = "show service-template"
    raw = _capture(command).replace("NONE", "", 1)
    name = "R" * 54
    raw = raw.replace(
        "DEFAULT_LINKSEC_POLICY_SHOULD_SECURE".ljust(49) + "NONE",
        name + "\n" + " " * 49 + "secure links",
    )
    policies = runtime.parse("iosxe", command, raw)["policies"]
    assert "description" not in policies["DEFAULT_LINKSEC_POLICY_MUST_SECURE"]
    assert policies[name]["description"] == "secure links"


def test_service_timer_placeholder(runtime: Muninn) -> None:
    """An unavailable timer need not carry units."""
    command = "show template service source user all"
    raw = _capture(command).replace("3600 sec", "N/A")
    result = runtime.parse("iosxe", command, raw)
    assert (
        "inactivity_timer_seconds" not in result["templates"]["webauth-global-inactive"]
    )


@pytest.mark.parametrize("heading", ["Current Policy:", "URL Redirect ACL:"])
def test_invalid_placeholder_label(runtime: Muninn, heading: str) -> None:
    """Check field names even when their values are missing."""
    command = "show access-session mac 000c.2911.69b9 details"
    raw = _capture(command).replace(heading, "BROKEN: --\n" + heading)
    with pytest.raises(ParseError, match="BROKEN"):
        runtime.parse("iosxe", command, raw)


def test_blocked_continuation(runtime: Muninn) -> None:
    """An unrelated row below a blocking reason is not a continuation."""
    raw = _capture("show access-session interface Gi1/0/25 details")
    command = "show access-session mac 0011.0100.0001 details"
    with pytest.raises(ParseError, match="BROKEN"):
        runtime.parse(
            "iosxe",
            command,
            raw.replace("Pending Deletion", "Pending Deletion\nBROKEN"),
        )


def test_invalid_service_mac(runtime: Muninn) -> None:
    """A malformed bound MAC cannot become a service key."""
    command = "show template binding target GigabitEthernet1/0/12"
    raw = _capture(command).replace("68-3B-78-7A-2C-90", "BROKEN")
    with pytest.raises(ParseError, match="BROKEN"):
        runtime.parse("iosxe", command, raw)
