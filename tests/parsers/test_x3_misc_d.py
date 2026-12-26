"""Edge cases derived from IOS-XE crypto, EEPROM, and diagnostic captures."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(command: str, case: str) -> str:
    folder = command.replace(" ", "_").replace("/", "_")
    return (Path(__file__).parent / "iosxe" / folder / case / "input.txt").read_text()


_RESULTS = "show diagnostic result switch 1 test all detail"


@pytest.mark.parametrize(
    ("command", "case", "text"),
    [
        ("show crypto gdoi ks coop version", "001_clients", "Client :"),
        ("show crypto gdoi rekey sa detail", "001_unicast", "294"),
        ("show crypto gdoi rekey sa detail", "001_unicast", "encrypt alg"),
        ("show crypto gkm gm replay", "001_mixed", "396920861"),
        ("show crypto ipsec internal dual", "001_filters", "154"),
        ("show crypto sockets internal", "001_state_machines", "14378"),
        ("show cts wireless profile policy xyz-policy", "001_profiles", "65001"),
        ("show diag subslot 0/1 eeprom detail", "001_daughter_board", "01 01 00"),
        ("show diagnostic events", "001_card", "10/15"),
        ("show diagnostic post", "001_load", "POST:"),
        (_RESULTS, "001_monitoring", "Total run count"),
    ],
)
def test_unreadable_row(command: str, case: str, text: str) -> None:
    """A malformed row between valid rows must identify the bad input."""
    output = _capture(command, case).replace(text, "unreadable", 1)
    with pytest.raises(ParseError, match="unreadable"):
        Muninn().parse("iosxe", command, output)


def test_partial_registration() -> None:
    """A down member can lack registration and rekey details."""
    command = "show crypto gdoi group getvpn1"
    output = _capture(command, "002_time").split("Registered with")[0]
    result = Muninn().parse("iosxe", command, output.replace("Registered", "Down"))
    member = result["groups"]["getvpn1"]["member_information"]["members"]["3.3.1.1"]
    assert member["registration_status"] == "Down"
    assert "registered_with" not in member


def test_placeholder_and_new_state() -> None:
    """Omit an unavailable counter and keep a new state word."""
    command = "show crypto gdoi ks members 42.42.42.1"
    output = _capture(command, "001_registered").replace("Registered", "Rejoining")
    result = Muninn().parse("iosxe", command, output.replace("1 msec", "N/A"))
    group = result["groups"]["bw-suiteB-v6"]
    assert "last_rekey_duration_ms" not in group
    member = group["key_servers"]["15.15.15.1"]["members"]["42.42.42.1"]
    assert member["gm_state"] == "Rejoining"


def test_repeated_port() -> None:
    """A second port block cannot replace a result in the first."""
    output = _capture(_RESULTS, "001_monitoring").replace("Port 25", "Port 24", 1)
    with pytest.raises(ParseError, match="Port 24"):
        Muninn().parse("iosxe", _RESULTS, output)


def test_repeated_socket_counter() -> None:
    """Counter names may recur only in different sections."""
    command = "show crypto sockets internal"
    output = _capture(command, "001_state_machines")
    with pytest.raises(ParseError, match="Open Socket"):
        Muninn().parse(
            "iosxe", command, output.replace("Close Socket", "Open Socket", 1)
        )


def test_registration_without_address() -> None:
    """An unassigned local address leaves the client state intact."""
    command = "show crypto gdoi group getvpn1"
    output = _capture(command, "002_time").replace(
        "local_addr 3.3.1.1", "local_addr --"
    )
    group = Muninn().parse("iosxe", command, output)["groups"]["getvpn1"]
    assert group["kgs_policy"] == group["p2p_policy"] == {"client_reg": "enabled"}


def test_wrapped_client_and_blank_version() -> None:
    """Keep clients across line wraps and empty version fields."""
    command = "show crypto gdoi ks coop version"
    output = _capture(command, "001_clients").replace(
        "CLIENT Version", "CLIENT\n  Version"
    )
    clients = Muninn().parse("iosxe", command, output.replace("2.0.1", ""))["clients"]
    assert clients["KS_POLICY_CLIENT"] == {"version": "2.0.0"}
    assert clients["GROUP_MEMBER_CLIENT"] == {}


@pytest.mark.parametrize(
    ("command", "case", "before", "after"),
    [
        (
            "show crypto gdoi ks coop version",
            "001_clients",
            "2.0.1",
            "-\nClient : GROUP_MEMBER_CLIENT Version : 2.0.1",
        ),
        (
            "show crypto gdoi rekey sa detail",
            "001_unicast",
            "num_active = 1",
            "num_active = -\nnum_active = 1",
        ),
    ],
)
def test_duplicate_after_placeholder(
    command: str, case: str, before: str, after: str
) -> None:
    """Reject repeated keys even if the first value was missing."""
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn().parse("iosxe", command, _capture(command, case).replace(before, after))


def test_sparse_kek_policy() -> None:
    """A blank or full algorithm column must leave the second label intact."""
    command = "show crypto gdoi rekey sa detail"
    output = (
        _capture(command, "001_unicast")
        .replace("disabled", "")
        .replace("GigabitEthernet", "")
    )
    output = output.replace("enabled     sig", "negotiating sig")
    policy = next(
        iter(Muninn().parse("iosxe", command, output)["kek_policies"].values())
    )
    assert "management_alg" not in policy and "interface" not in policy
    assert policy["encrypt_alg"] == "AES"
    assert policy["sig_hash_algorithm"] == "negotiating"
    assert policy["sig_key_length"] == 294


def test_sparse_replay() -> None:
    """Read the other half of each paired replay statistic."""
    command = "show crypto gkm gm replay"
    output = (
        _capture(command, "001_mixed").replace("396920861", "").replace("0 Max", " Max")
    )
    output = output.replace("is not enabled", "is suspended", 1)
    groups = Muninn().parse("iosxe", command, output)["groups"]
    assert groups["bw600"] == {"status": "suspended"}
    replay = groups["bw6000"]
    assert "output_packets" not in replay and replay["input_packets"] == 2209247136
    assert "time_sync_error" not in replay and replay["max_time_delta_seconds"] == 0.0


@pytest.mark.parametrize("value", ["", "not applicable"])
def test_sparse_socket_counters(value: str) -> None:
    """Keep the right counter when the left value is absent."""
    command = "show crypto sockets internal"
    output = _capture(command, "001_state_machines").replace("4994", value, 1)
    messages = Muninn().parse("iosxe", command, output)["messages"]
    assert "Open Socket" not in messages and messages["Close Socket"] == 14378


def test_full_description_heading() -> None:
    """A name can run directly up to the colon."""
    command = "show diagnostic description module 1 test all"
    output = _capture(command, "001_descriptions").replace(
        "TestFantray :", "TestFantray:"
    )
    assert "TestFantray" in Muninn().parse("iosxe", command, output)["tests"]


def test_sparse_event_columns() -> None:
    """Missing ET, card, and message fields leave adjacent fields in place."""
    command = "show diagnostic events"
    output = _capture(command, "001_card").replace("I  [1]", "   [-]", 1)
    output = output.replace("TestGoldPktLoopback Passed", "")
    events = Muninn().parse("iosxe", command, output)["events"]
    assert events[0] == {
        "time_stamp": "10/15 23:40:20.565",
        "event_message": "TestPhyLoopback Passed",
    }
    assert "event_message" not in events[1] and events[1]["card"] == "1"


def test_post_alias_and_repeated_phases() -> None:
    """Both spellings retain repeated events and partial load readings."""
    command = "show diagnostic post"
    start = "POST: MBIST Tests : Begin"
    output = _capture(command, "001_load").replace(start, f"{start}\n{start}", 1)
    output = output.replace("0%/2%", "N/A/2%")
    result = Muninn().parse("iosxe", command, output)
    assert result == Muninn().parse("iosxe", "show post", output)
    assert result["switches"]["1"][0] == result["switches"]["1"][1]
    assert "five_seconds_percent" not in result["load"]
    assert result["switch_headers"]["1"]["load"]["five_seconds_percent"] == 0


def test_diagnostic_post_echo(runtime: Muninn) -> None:
    """A diagnostic echo preserves mixed histories and identifies empty replies."""
    command = "show diagnostic post"
    output = _capture("show post", "003_mixed")
    assert runtime.parse("iosxe", command, f"sw#sh diagnostic post\n{output}") == (
        runtime.parse("iosxe", "show post", output)
    )
    empty = output.partition("Switch 2")[0]
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, f"sw#{command}\r\n{empty}sw#")


def test_sparse_port_and_error_code() -> None:
    """Align sparse results by port and retain the name of an absent code."""
    output = _capture(_RESULTS, "001_monitoring").replace("U  U  U", "   .  X", 1)
    output = output.replace("3 (DIAG_SKIPPED)", "- (DIAG_SKIPPED)", 1)
    test = Muninn().parse("iosxe", _RESULTS, output)["tests"]["1"]
    assert "1" not in test["ports"] and test["ports"]["2"] == "."
    assert test["ports"]["3"] == "X"
    assert "error_code" not in test and test["error_name"] == "DIAG_SKIPPED"
