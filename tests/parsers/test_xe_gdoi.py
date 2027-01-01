"""Edge cases based on IOS-XE GDOI captures."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


_ROWS = [
    ("show crypto gdoi", "spi:"),
    ("show crypto gdoi detail", "access-list"),
    ("show crypto gdoi gm", "Local addr/port"),
    ("show crypto gdoi gm rekey detail", "New     :"),
    ("show crypto gdoi gm dataplan counter", "#pkts tagged"),
    ("show crypto gdoi gm dataplane counters", "#pkts tagged"),
    ("show crypto gdoi ks", "access-list"),
    ("show crypto gdoi ks detail", "Local Priority"),
    ("show crypto gdoi ks acl", "deny tcp"),
    ("show crypto gdoi ks policy", "sig size"),
    ("show crypto gdoi ks members", "Sent seq num"),
    ("show crypto gdoi ks members summary", "44.44.44.1"),
    ("show crypto gdoi ks coop detail", "Ann msgs recv"),
]


@pytest.mark.parametrize("command", [command for command, _ in _ROWS])
def test_command_echo(command: str) -> None:
    """Surrounding prompts and repeated command echoes leave a report intact."""
    raw = _capture(command)
    wrapped = f"R1# {command}\n{raw}\nR1#".replace("\n", "\r\n")
    assert Muninn.parse("iosxe", command, wrapped) == Muninn.parse(
        "iosxe", command, raw
    )


@pytest.mark.parametrize(("command", "marker"), _ROWS)
def test_unreadable_row(command: str, marker: str) -> None:
    """An unreadable data row between valid rows must be visible."""
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if marker in line)
    # Keep a recognizable label when corrupting a value in extensible reports.
    label = {
        "show crypto gdoi": "spi: ",
        "show crypto gdoi detail": "access-list ",
        "show crypto gdoi gm": "Local addr/port: ",
    }.get(command, "")
    with pytest.raises(ParseError, match="unreadable row"):
        Muninn.parse("iosxe", command, raw.replace(row, label + "unreadable row", 1))


def test_down_peer() -> None:
    """A down session may lack counters."""
    command = "show crypto gdoi ks coop detail"
    raw = _capture(command).partition("Counters:")[0].replace("Established", "Down")
    raw = raw.replace("Remaining Time: 11", "Remaining Time: never")
    group = Muninn.parse("iosxe", command, raw)["groups"]["bw600-IPV6_eft"]
    assert group["primary_timers"]["remaining_time"] == "never"
    peer = group["peer_sessions"]["1"]
    assert peer["ike_status"] == "Down"
    assert "counters" not in peer


def test_member_vrfs() -> None:
    """The same address can occur in two VRFs with distinct registration state."""
    command = "show crypto gdoi gm"
    raw = _capture(command).replace("vrf: None", "vrf: blue")
    second = raw[raw.index("Group member") :].replace("blue", "red")
    second = second.replace("Registered", "Idle", 1).replace("518 sec", "never")
    group = Muninn.parse("iosxe", command, raw + "\n" + second)["groups"]["getvpn1"]
    assert group["vrfs"]["blue"]["3.3.1.1"]["registration_status"] == "Registered"
    member = group["vrfs"]["red"]["3.3.1.1"]
    assert member["registration_status"] == "Idle"
    assert member["re_registers_in_seconds"] == "never"


def test_duplicate_spi() -> None:
    """A repeated SPI must not overwrite a TEK."""
    command = "show crypto gdoi ks policy"
    raw = _capture(command).replace("0x3A14695B", "0xEE021924")
    with pytest.raises(ParseError, match="Duplicate.*0xEE021924"):
        Muninn.parse("iosxe", command, raw)


@pytest.mark.parametrize("value", ["N/A", ""])
def test_counter_columns(value: str) -> None:
    """A placeholder in one column leaves the other count intact."""
    command = "show crypto gdoi gm dataplan counter"
    raw = _capture(command).replace("21592009", value)
    group = Muninn.parse("iosxe", command, raw)["groups"]["getvpn1"]
    assert "encrypt" not in group
    assert group["decrypt"] == 0


def test_unassigned_endpoints() -> None:
    """An absent endpoint or timer does not hide the remaining settings."""
    command = "show crypto gdoi gm"
    raw = _capture(command).replace("1.1.1.1/848", "N/A")
    raw = raw.replace("None/None", "N/A/inside").replace("518 sec", "-- sec")
    member = Muninn.parse("iosxe", command, raw)["groups"]["getvpn1"]["members"]
    assert member["3.3.1.1"]["ivrf"] == "inside"
    for field in ("fvrf", "remote_address", "remote_port", "re_registers_in_seconds"):
        assert field not in member["3.3.1.1"]


@pytest.mark.parametrize(
    "command", ["show crypto gdoi ks members", "show crypto gdoi ks members summary"]
)
def test_repeated_member_across_servers(command: str) -> None:
    """A member seen by two key servers retains both registrations."""
    raw = _capture(command).replace("54.54.54.1", "44.44.44.1")
    servers = Muninn.parse("iosxe", command, raw)["groups"]["bw6000"]["key_servers"]
    assert "44.44.44.1" in servers["15.15.15.1"]["members"]
    assert "44.44.44.1" in servers["16.16.16.1"]["members"]
    with pytest.raises(ParseError, match="Duplicate"):
        Muninn.parse("iosxe", command, raw.replace("16.16.16.1", "15.15.15.1"))


def test_missing_member_fields() -> None:
    """Idle members can omit their version, VRF, and remote port."""
    command = "show crypto gdoi gm"
    raw = _capture(command).replace("vrf: None", "").replace("1.1.1.1/848", "1.1.1.1/")
    member = Muninn.parse("iosxe", command, raw)["groups"]["getvpn1"]["members"][
        "3.3.1.1"
    ]
    assert member["remote_address"] == "1.1.1.1"
    assert "remote_port" not in member

    command = "show crypto gdoi ks members"
    raw = (
        _capture(command)
        .replace("GM Version: 1.0.25", "")
        .replace("Registered", "Idle")
        .replace("10000 msec", "not set")
        .replace("Sent seq num : 0", "Sent seq num : not set")
    )
    group = Muninn.parse("iosxe", command, raw)["groups"]["bw6000"]
    assert "last_rekey_duration_ms" not in group
    member = group["key_servers"]["15.15.15.1"]["members"]["44.44.44.1"]
    assert member["gm_state"] == "Idle"
    assert member["sent_seq_num"] == [0, 0, 0]
    assert "gm_version" not in member


def test_sa_placeholders() -> None:
    """Keep the SPI key and remaining lifetime when its decimal form is missing."""
    command = "show crypto gdoi"
    raw = _capture(command).replace("1516893470", "N/A").replace("(510)", "(never)")
    raw = raw.replace("32 (bytes)", "--- (bytes)")
    group = Muninn.parse("iosxe", command, raw)["groups"]["getvpn1"]
    sa = group["tek_policy"]["interfaces"]["GigabitEthernet0/0/1"]["0x5A69F51E"]
    assert "spi_decimal" not in sa
    assert "alg_key_size_bytes" not in sa
    assert sa["remaining_key_lifetime_seconds"] == "never"


def test_redundancy_without_status() -> None:
    """A placeholder status still introduces the local key server fields."""
    command = "show crypto gdoi ks detail"
    raw = _capture(command).replace(": Configured", ": N/A")
    raw = raw.replace("Group Name               : bw6000", "")
    result = Muninn.parse("iosxe", command, raw.replace("box: 12", "box: ---"))
    assert "total_group_members_registered" not in result
    group = result["groups"]["bw6000"]
    assert "status" not in group["redundancy"]
    assert group["redundancy"]["local_priority"] == 245


@pytest.mark.parametrize("gap", ["", " "])
def test_policy_columns(gap: str) -> None:
    """Wrapping a header and filling the first column must preserve both values."""
    command = "show crypto gdoi ks policy"
    raw = _capture(command)
    edited = raw.replace(" server ", "\n server ").replace(
        "disabled      encrypt", f"disabled{gap}encrypt"
    )
    edited = edited.replace("1200          remaining", "1200remaining")
    assert Muninn.parse("iosxe", command, edited) == Muninn.parse("iosxe", command, raw)


@pytest.mark.parametrize("label", ["encrypt alg", "0xEE021924"])
def test_invalid_policy_column(label: str) -> None:
    """An unreadable second label or SPI cannot become policy data."""
    command = "show crypto gdoi ks policy"
    with pytest.raises(ParseError, match="garbage"):
        Muninn.parse("iosxe", command, _capture(command).replace(label, "garbage"))


def test_rekey_cookies() -> None:
    """A blank local cookie must not capture the peer's cookie."""
    command = "show crypto gdoi gm rekey detail"
    raw = _capture(command).replace("C5AC6039", " " * 8).replace("88AD3ACA", "")
    raw = raw.replace("44327", "not set")
    groups = Muninn.parse("iosxe", command, raw)["groups"]
    sa = groups["bw6000"]["rekey_sas"]["New"]
    assert "my_cookie" not in sa
    assert sa["his_cookie"] == "A440633E"
    assert "his_cookie" not in groups["bw600-IPV6"]["rekey_sas"]["New"]
    assert "conn_id" not in groups["bw600-IPV6"]["rekey_sas"]["New"]


def test_summary_columns() -> None:
    """Locate missing counters by heading and handle wrapped identifiers."""
    command = "show crypto gdoi ks members summary"
    raw = _capture(command).replace("bw6000, ID:", "bw6000,\n ID:")
    raw = raw.replace("Group Members: 2", "Group Members: not set", 1)
    raw = raw.replace("0               0", "                7", 1)
    raw = raw.replace("0               0", "3", 1)
    raw = raw.replace("41.41.41.1   ", "2001:db8:100::1\n               ")
    groups = Muninn.parse("iosxe", command, raw)["groups"]
    assert "group_members" not in groups["bw6000"]
    servers = groups["bw6000"]["key_servers"]
    first = servers["15.15.15.1"]["members"]["44.44.44.1"]
    second = servers["16.16.16.1"]["members"]["54.54.54.1"]
    assert first == {"version": "1.0.25", "rekey_ack_missed": 7}
    assert second == {"version": "1.0.25", "rekey_sent": 3}
    assert (
        "2001:db8:100::1"
        in groups["bw600-IPV6"]["key_servers"]["15.15.15.1"]["members"]
    )


@pytest.mark.parametrize(
    ("command", "bad"),
    [
        ("show crypto gdoi gm rekey detail", "Invalid: garbage data in five columns"),
        ("show crypto gdoi ks members summary", "garbage data 2 3"),
    ],
)
def test_invalid_table_row(command: str, bad: str) -> None:
    """The right column count alone does not make a valid row."""
    with pytest.raises(ParseError, match="garbage"):
        Muninn.parse("iosxe", command, _capture(command) + "\n" + bad)
