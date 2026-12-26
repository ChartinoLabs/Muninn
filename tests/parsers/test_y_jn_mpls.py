"""Exercise Junos session and label edge cases using edited captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str) -> str:
    directory = (
        Path(__file__).parent
        / "juniper_junos"
        / command.replace(" ", "_").replace("/", "_")
    )
    (path,) = directory.glob("001_*/input.txt")
    return path.read_text()


@pytest.mark.parametrize(
    ("command", "value"),
    [
        ("show bfd session", "10.0.0.1"),
        ("show ldp database session 10.34.2.250", "10.34.2.250/32"),
        ("show ldp overview", "Link hello interval"),
        ("show ldp session 10.169.14.240 detail", "10.169.14.157"),
        ("show lldp", "Connection Hold timer"),
        ("show rsvp neighbor detail", "Hello: sent"),
        ("show rsvp session transit", "10.64.4.4"),
        ("show mpls lsp name test_lsp_01 extensive", "10.49.194.65"),
        ("show mpls lsp name test_lsp_01 extensive", "refreshing, Message ID: 74"),
    ],
)
def test_unreadable_row(runtime: Muninn, command: str, value: str) -> None:
    """Identify the offending line even inside a continuation or detail block."""
    text = _capture(command).replace(value, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("junos", command, text)


def test_bfd_peer(runtime: Muninn) -> None:
    """Keep distinct sessions on one peer, including a missing interface."""
    command = "show bfd session"
    text = _capture(command).replace("10.0.0.1", "10.0.0.2").replace("Up", "Down", 1)
    result = runtime.parse("junos", command, "{primary:node0}\n" + text + "\n{master}")
    peer = result["sessions"]["10.0.0.2"]
    assert peer["without_interface"]["state"] == "Down"
    assert peer["interfaces"]["ge-0/0/0.0"]["state"] == "Up"


def test_duplicate_path(runtime: Muninn) -> None:
    """Reject an identical name at the same endpoints."""
    command = "show rsvp session"
    text = _capture(command).replace("test_lsp_02", "test_lsp_01")
    with pytest.raises(ParseError, match="test_lsp_01"):
        runtime.parse("junos", command, text)


def test_session_states(runtime: Muninn) -> None:
    """Associate unfamiliar states and repeated mode lines with the right instance."""
    command = "show ldp overview"
    text = _capture(command)
    second = text.split("Instance: master")[1].replace("Operational", "Restarting")
    result = runtime.parse("junos", command, text + "\nInstance: blue" + second)
    sessions = result["instances"]["blue"]["downstream_unsolicited_sessions"]
    assert sessions["Restarting"] == {
        "count": 1,
        "retention": "liberal",
        "control": "ordered",
    }


def test_database_echo(runtime: Muninn) -> None:
    """The abbreviated database invocation prints the same two tables."""
    command = "show ldp database session 10.34.2.250"
    text = _capture(command)
    assert runtime.parse("junos", command, text) == runtime.parse(
        "junos", "show ldp database 10.34.2.250", text
    )


def test_terminal_prompts(runtime: Muninn) -> None:
    """Remove the terminal prompt around an echo, even with role lines and CRLF."""
    command = "show lldp"
    text = _capture(command)
    terminal = f"{{master}}\nuser@mx> {command}\n{text}\n{{primary:node0}}\nuser@mx>"
    assert runtime.parse("junos", command, terminal.replace("\n", "\r\n")) == (
        runtime.parse("junos", command, text)
    )


@pytest.mark.parametrize(
    ("command", "old", "new", "field"),
    [
        ("ping mpls rsvp test_lsp_01", "0%", "--%", "packet_loss_percent"),
        ("show lldp", "30 seconds", "N/A seconds", "advertisement_interval_seconds"),
        ("show bfd session", "4.0 pps", "- pps", "cumulative_transmit_rate_pps"),
        ("show ldp overview", "Operational: 1", "Operational: -", "count"),
        (
            "show ldp session 10.169.14.240 detail",
            "Maximum PDU: 4096",
            "Maximum PDU: --",
            "maximum_pdu",
        ),
    ],
)
def test_numeric_placeholder(
    runtime: Muninn, command: str, old: str, new: str, field: str
) -> None:
    """Omit the numeric field alone, keeping the surrounding values."""
    text = _capture(command)
    expected = runtime.parse("junos", command, text)
    if command == "show ldp overview":
        del expected["instances"]["master"]["downstream_unsolicited_sessions"][
            "Operational"
        ][field]
    elif command.startswith("show ldp session"):
        del expected["sessions"]["10.169.14.240"][field]
    else:
        del expected[field]
    assert runtime.parse("junos", command, text.replace(old, new, 1)) == expected


def test_bfd_missing_columns(runtime: Muninn) -> None:
    """Leave blank BFD timers and multipliers out of their own sessions."""
    command = "show bfd session"
    text = (
        _capture(command)
        .replace("0.500", "     ", 1)
        .replace("0.500        3", "0.500")
    )
    peers = runtime.parse("junos", command, text)["sessions"]
    assert peers["10.0.0.1"]["without_interface"] == {
        "state": "Up",
        "detect_time": 1.5,
        "multiplier": 3,
    }
    assert peers["10.0.0.2"]["interfaces"]["ge-0/0/0.0"] == {
        "state": "Up",
        "detect_time": 1.5,
        "transmit_interval": 0.5,
    }


def test_bfd_unavailable_timers(runtime: Muninn) -> None:
    """A multihop session may have two unavailable timers and no interface."""
    command = "show bfd session"
    text = _capture(command).replace("1.500     0.500", "-     -", 1)
    peer = runtime.parse("junos", command, text)["sessions"]["10.0.0.1"]
    assert peer["without_interface"] == {"state": "Up", "multiplier": 3}


def test_bfd_client_placeholders(runtime: Muninn) -> None:
    """Keep the available client interval and discriminator."""
    command = "show bfd session address 10.144.0.2 extensive"
    text = _capture(command).replace("TX interval 1.000", "TX interval --", 1)
    text = text.replace("remote discriminator 772", "remote discriminator -")
    peer = runtime.parse("junos", command, text)["sessions"]["10.144.0.2"]
    entry = peer["interfaces"]["ge-0/0/0.0"]
    area = entry["clients"]["OSPF"]["realms"]["ospf-v2"]["0.0.0.0"]
    assert area == {"rx_interval": 1.0}
    assert "remote_discriminator" not in entry and entry["local_discriminator"] == 350


def test_label_placeholder(runtime: Muninn) -> None:
    """Keep a reported prefix when its label and the count are placeholders."""
    command = "show ldp database session 10.34.2.250"
    text = _capture(command).replace("3      10", "-      10", 1)
    result = runtime.parse("junos", command, text.replace("received: 2", "received: -"))
    session = result["sessions"]["10.169.14.240:0"]["10.34.2.250:0"]
    assert session["input"] == {
        "labels": {"10.34.2.250/32": {}, "10.169.14.240/32": {"label": 16}}
    }


@pytest.mark.parametrize("separator", ["", "\n                   "])
def test_ldp_interface_columns(runtime: Muninn, separator: str) -> None:
    """Separate a full-width or wrapped name from the address and optional timers."""
    command = "show ldp interface ge-0/0/0.0 detail"
    name = "et-123/456/789.1234"
    text = _capture(command).replace("ge-0/0/0.0         ", name + separator)
    text = text.replace("1      1", "1").replace("Hold time: 15", "Hold time: -")
    entry = runtime.parse("junos", command, text)["interfaces"][name]
    assert entry["address"] == "10.169.14.157" and entry["neighbor_count"] == 1
    assert "next_hello" not in entry and "hold_time" not in entry


def test_ldp_blank_count(runtime: Muninn) -> None:
    """Next hello stays in its own column when the neighbor count is blank."""
    command = "show ldp interface ge-0/0/0.0"
    text = _capture(command).replace("10.169.14.157", "-".ljust(13))
    text = text.replace("1      3", "       3")
    entry = runtime.parse("junos", command, text)["interfaces"]["ge-0/0/0.0"]
    assert "address" not in entry and "neighbor_count" not in entry
    assert entry["next_hello"] == 3


def test_rsvp_neighbor_columns(runtime: Muninn) -> None:
    """Keep the first hello counter when the next two counters are unavailable."""
    command = "show rsvp neighbor"
    text = _capture(command).replace("106/0    0", "106/N/A")
    text = text.replace("15:55  0/0       15:52", "15:55  --             ")
    entry = runtime.parse("junos", command, text)["neighbors"]["10.34.3.252"]
    assert "up_count" not in entry and "last_changed_time" not in entry
    assert entry["hello_sent"] == 106 and entry["hello_interval_seconds"] == 9
    assert "hello_received" not in entry and "messages_received" not in entry


def test_zero_learned(runtime: Muninn) -> None:
    """Honor an explicit learned count of zero."""
    command = "show rsvp neighbor"
    text = _capture(command).split("10.34.3.252")[0].replace("4 learned", "0 learned")
    assert runtime.parse("junos", command, text) == {"learned": 0, "neighbors": {}}


def test_rsvp_blank_labels(runtime: Muninn) -> None:
    """Preserve each label's direction and allow an absent style on a down path."""
    command = "show rsvp session"
    text = _capture(command).replace("46       44", "         44")
    text = text.replace("37       35", "37         ").replace("1 FF", "-   ", 1)
    text = text.replace("Up       0", "Idle     -", 1)
    text = text.replace("Up       0", "Up        ", 1)
    text = text.replace("test_lsp_03", "\n       test_lsp_03")
    result = runtime.parse("junos", command, text)
    paths = result["directions"]["Transit"]["sessions"]["10.49.194.125"][
        "10.49.194.127"
    ]
    assert paths["test_lsp_01"] == {"state": "Idle", "label_out": 44}
    assert paths["test_lsp_03"]["label_out"] == 26
    assert "active_route" not in paths["test_lsp_02"]
    assert paths["test_lsp_02"]["style"] == "1 FF"
    assert paths["test_lsp_02"]["label_in"] == 37
    assert "label_out" not in paths["test_lsp_02"]


def test_lsp_placeholders(runtime: Muninn) -> None:
    """Keep FRR, traffic, and message details with missing numeric fields."""
    command = "show mpls lsp name test_lsp_01 extensive"
    text = _capture(command).replace("ActiveRoute: 0", "ActiveRoute: -")
    text = text.replace("rate 0bps", "rate -bps").replace(
        "Refresh: 30", "Refresh: -", 1
    )
    text = text.replace("1 pkts", "- pkts", 1).replace(
        "Message ID: 23", "Message ID: -", 1
    )
    result = runtime.parse("junos", command, text)
    paths = result["directions"]["Transit"]["sessions"]["10.49.194.125"][
        "10.49.194.127"
    ]
    path = paths["test_lsp_01"]
    assert "active_route" not in path and "rate_bps" not in path["tspec"]
    assert "refresh_seconds" not in path["enhanced_frr"]["Upstream"]
    message = path["path_received"]
    assert "packets" not in message and "message_id" not in message
    assert message["epoch"] == 385353


@pytest.mark.parametrize("separator", ["", "\n                "])
def test_bfd_full_interface(runtime: Muninn, separator: str) -> None:
    """Keep the detect timer separate from a full-width interface."""
    command = "show bfd session"
    name = "ge-0/0/0.012345"
    text = _capture(command).replace("ge-0/0/0.0     ", name + separator)
    peer = runtime.parse("junos", command, text)["sessions"]["10.0.0.2"]
    assert peer["interfaces"][name]["detect_time"] == 1.5


def test_bfd_down_without_timers(runtime: Muninn) -> None:
    """A sparse session must not consume its first detail line as timers."""
    command = "show bfd session address 10.0.0.2 detail"
    text = _capture(command).replace("3.000     1.000        6", "")
    text = text.replace("00:00:08, previous up time 00:13:57", "1d 00:00:08")
    text = text.split("Cumulative")[0].replace("1 sessions", "-- sessions")
    result = runtime.parse("junos", command, text)
    assert "total_sessions" not in result and result["total_clients"] == 0
    entry = result["sessions"]["10.0.0.2"]["interfaces"]["ge-0/0/4.0"]
    assert entry["session_down_time"] == "1d 00:00:08"
    assert "previous_up_time" not in entry and "detect_time" not in entry


def test_bfd_sparse_columns(runtime: Muninn) -> None:
    """Keep timers beside a full interface and leave a blank state out."""
    command = "show bfd session"
    text = _capture(command).replace("Up", "  ").replace("0.500        3", "0.500")
    text = text.replace("ge-0/0/0.0     ", "ge-0/0/0.012345")
    peers = runtime.parse("junos", command, text)["sessions"]
    timers = {"detect_time": 1.5, "transmit_interval": 0.5}
    assert peers["10.0.0.1"]["without_interface"] == timers
    assert peers["10.0.0.2"]["interfaces"]["ge-0/0/0.012345"] == timers


@pytest.mark.parametrize("value", ["-", "N/A", ""])
def test_missing_label_space(runtime: Muninn, value: str) -> None:
    """A missing label space must not shift the next hello into the count."""
    command = "show ldp interface ge-0/0/0.0"
    text = _capture(command).replace("10.169.14.240:0", value.ljust(15))
    text = text.replace("1      3", "       3")
    entry = runtime.parse("junos", command, text)["interfaces"]["ge-0/0/0.0"]
    assert entry == {
        "interface": "ge-0/0/0.0",
        "address": "10.169.14.157",
        "next_hello": 3,
    }


def test_database_missing_count(runtime: Muninn) -> None:
    """Retain bindings without a count and reject a missing table body."""
    command = "show ldp database session 10.34.2.250"
    text = _capture(command)
    expected = runtime.parse("junos", command, text)
    del expected["sessions"]["10.169.14.240:0"]["10.34.2.250:0"]["input"][
        "labels_received"
    ]
    assert (
        runtime.parse("junos", command, text.replace("Labels received: 2", ""))
        == expected
    )
    with pytest.raises(ParseError, match="Missing label bindings"):
        runtime.parse("junos", command, text.split("Prefix")[0] + "Prefix")


def test_ldp_uptime(runtime: Muninn) -> None:
    """Keep a day prefix in elapsed times."""
    command = "show ldp session 10.169.14.240 detail"
    text = _capture(command).replace("Up for ", "Up for 2d ")
    peer = runtime.parse("junos", command, text)["sessions"]["10.169.14.240"]
    assert peer["up_for"] == "2d 00:00:47"


def test_rsvp_sparse_neighbor(runtime: Muninn) -> None:
    """Keep a neighbor with unreported totals and no hello statistics."""
    command = "show rsvp neighbor"
    text = _capture(command).replace("4 learned", "- learned")
    result = runtime.parse(
        "junos", command, text.replace("15:52        9   106/0    0", "")
    )
    assert "learned" not in result
    assert result["neighbors"]["10.34.3.252"] == {
        "address": "10.34.3.252",
        "idle_seconds": "15:55",
        "up_count": 0,
        "down_count": 0,
    }


def test_rsvp_wrapped_sparse_path(runtime: Muninn) -> None:
    """Preserve a missing outgoing label before a wrapped name."""
    command = "show rsvp session transit"
    text = _capture(command).replace("22       22 test", "22\n        test")
    text = text.replace("1 sessions", "- sessions").replace("Up 1,", "Up N/A,")
    direction = runtime.parse("junos", command, text)["directions"]["Transit"]
    assert "session_count" not in direction and "up" not in direction
    path = direction["sessions"]["10.64.4.4"]["10.16.2.2"]["test_lsp_01"]
    assert path == {"state": "Up", "active_route": 0, "style": "1 FF", "label_in": 22}


def test_rsvp_blank_state(runtime: Muninn) -> None:
    """A missing state must not absorb the active route count."""
    command = "show rsvp session transit"
    text = _capture(command).replace("Up       0", "         0")
    direction = runtime.parse("junos", command, text)["directions"]["Transit"]
    path = direction["sessions"]["10.64.4.4"]["10.16.2.2"]["test_lsp_01"]
    assert "state" not in path and path["active_route"] == 0 and path["style"] == "1 FF"


def test_wrapped_routes(runtime: Muninn) -> None:
    """Join both kinds of route before starting the next path."""
    command = "show mpls lsp name test_lsp_01 extensive"
    text = _capture(command)
    wrapped = text.replace(" 10.49.194.66", "\n        10.49.194.66")
    assert runtime.parse("junos", command, wrapped) == runtime.parse(
        "junos", command, text
    )
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("junos", command, wrapped.replace("10.49.194.66", "unreadable"))


def test_resv_message_direction(runtime: Muninn) -> None:
    """Omit an empty outgoing section and reject a misplaced outgoing state."""
    command = "show mpls lsp name test_lsp_01 extensive"
    text = _capture(command)
    message = "outgoing message state: refreshing, Message ID: 74, Epoch: 385318"
    result = runtime.parse("junos", command, text.replace(message, ""))
    paths = result["directions"]["Transit"]["sessions"]["10.49.194.125"][
        "10.49.194.127"
    ]
    assert "resv_sent" not in paths["test_lsp_01"]
    with pytest.raises(ParseError, match="outgoing message state"):
        runtime.parse(
            "junos",
            command,
            text.replace("incoming message handle", "outgoing message state", 1),
        )
