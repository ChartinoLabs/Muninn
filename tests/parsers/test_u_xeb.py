"""Regression tests for ISAKMP profiles and syslog destination details."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_FIXTURES = Path(__file__).parent
_SA = "show crypto isakmp sa"


def _association() -> str:
    return (
        _FIXTURES / "iosxe/show_crypto_isakmp_sa/003_profile_name/input.txt"
    ).read_text()


def test_profile_is_per_connection(runtime: Muninn) -> None:
    """A second profile on the same peer must not add a status."""
    text = _association()
    row = text.splitlines()[2]
    second = row.replace("29609", "29610").replace("test1", "test2")
    text = text.replace(row, f"{row}\n{second}")
    result = runtime.parse("iosxe", _SA, text)
    assert result["ipv4_sa"]["29610"]["isakmp_profile_name"] == "test2"
    assert result["established_peers"]["100.0.10.2"]["100.13.220.2"] == {
        "statuses": ["ACTIVE"]
    }
    deleted = runtime.parse("iosxe", _SA, _association().replace("test1", "(deleted)"))
    assert "established_peers" not in deleted
    assert "isakmp_profile_name" not in deleted["ipv4_sa"]["29609"]


@pytest.mark.parametrize(
    "bad", ["29609 ACTIVE test1 extra", "bad ACTIVE", "29609", "29609 (deleted)"]
)
def test_unreadable_association(runtime: Muninn, bad: str) -> None:
    """A malformed row must not turn a populated table into an empty one."""
    text = _association().replace("29609 ACTIVE test1", bad)
    with pytest.raises(ParseError, match="QM_IDLE"):
        runtime.parse("iosxe", _SA, text)


def test_parentheses_in_association_words(runtime: Muninn) -> None:
    """Only the standalone deletion marker means a deleted association."""
    text = _association().replace("ACTIVE test1", "OPEN(WAIT) sales(1)")
    row = runtime.parse("iosxe", _SA, text)["ipv4_sa"]["29609"]
    assert row["status"] == "OPEN(WAIT)"
    assert row["isakmp_profile_name"] == "sales(1)"
    assert "deleted" not in row


def test_association_notices(runtime: Muninn) -> None:
    """Accept notices around a table while keeping unreadable rows fatal."""
    body = _association().replace("test1", "not set").replace("QM_IDLE", "MM_WAIT")
    text = f"edge#{_SA}\nTime source is NTP\n{body}\n% Notice\nedge#"
    result = runtime.parse("iosxe", _SA, text.replace("\n", "\r\n"))
    assert result["ipv4_sa"]["29609"]["state"] == "MM_WAIT"
    assert "isakmp_profile_name" not in result["ipv4_sa"]["29609"]
    assert "established_peers" not in result


def test_unknown_association_lines(runtime: Muninn) -> None:
    """Only address rows belong to the association table."""
    text = _association()
    edited = text.replace("\n", "\nWidget count: 5\n")
    assert runtime.parse("iosxe", _SA, edited) == runtime.parse("iosxe", _SA, text)


def _tls_logging() -> str:
    text = (_FIXTURES / "ios/show_logging/002_with_hosts/input.txt").read_text()
    text = text.replace(
        "No Inactive Message Discriminator.",
        "Inactive Message Discriminator:\ntest      mnemonics      drops    CONFIG_I\n"
        '\ndis1      msg-body       drops    "Configured from console by cisco"\n'
        "\ntest2     msg-body       drops    Configured from console by cisco on vty0 "
        "(173.39.61.194)",
    )
    text = text.replace(
        "filtering disabled\n    Exception",
        "filtering enabled (0 messages logged)\n    Exception",
    )
    text = text.replace("10.19.33.4  (udp port 888", "10.64.69.167  (tls port 6514")
    text = text.replace(
        "link down),\n              0 message lines logged",
        "link up),\n              39 message lines logged",
    )
    text = text.replace(
        "        Logging Source",
        "              tls-profile: syslog-tls-1\n        Logging Source",
    )
    suites = "aes-128-cbc-sha ecdhe-rsa-aes-cbc-sha2 tls13-chacha20-poly1305-sha256"
    return text.replace(
        "Log Buffer",
        f"""    TLS Profiles:
        Profile Name: syslog_tls_1
              Ciphersuites: Default
              Trustpoint: Default
              TLS version: Default
        Profile Name: syslog-tls-1
              Ciphersuites:  {suites}
              Trustpoint: tp1
              TLS version: TLSv1.3

Log Buffer""",
    )


@pytest.mark.parametrize("os", ["ios", "iosxe"])
def test_tls_host_and_profiles(runtime: Muninn, os: str) -> None:
    """Keep TLS settings separate from another host and its counters."""
    result = runtime.parse(os, "show logging", _tls_logging())
    hosts = result["trap_logging"]["hosts"]
    assert hosts["192.168.1.3"]["message_lines_logged"] == 787
    assert "tls_profile" not in hosts["192.168.1.3"]
    assert hosts["10.64.69.167"] == {
        "protocol": "tls",
        "port": 6514,
        "audit_disabled": True,
        "link_status": "up",
        "message_lines_logged": 39,
        "message_lines_rate_limited": 0,
        "message_lines_dropped_by_md": 0,
        "xml_disabled": True,
        "sequence_number_disabled": True,
        "filtering_disabled": True,
        "tls_profile": "syslog-tls-1",
    }
    assert result["source_interfaces"] == [{"interface": "Vlan200"}]
    assert result["tls_profiles"] == {
        "syslog_tls_1": {
            "ciphersuites": ["Default"],
            "trustpoint": "Default",
            "tls_version": "Default",
        },
        "syslog-tls-1": {
            "ciphersuites": [
                "aes-128-cbc-sha",
                "ecdhe-rsa-aes-cbc-sha2",
                "tls13-chacha20-poly1305-sha256",
            ],
            "trustpoint": "tp1",
            "tls_version": "TLSv1.3",
        },
    }
    assert result["buffer_logging"]["filtering_messages_logged"] == 0
    rules = result["inactive_message_discriminators"]
    assert rules["test"] == {
        "type": "mnemonics",
        "action": "drops",
        "pattern": "CONFIG_I",
    }
    assert rules["dis1"]["pattern"] == '"Configured from console by cisco"'
    assert rules["test2"]["pattern"].endswith("vty0 (173.39.61.194)")


def test_unknown_logging_lines(runtime: Muninn) -> None:
    """Unrelated lines must not split a wrapped row or detach the next detail."""
    wrapped = (_FIXTURES / "ios/show_logging/009_wrapped_syslog/input.txt").read_text()
    for text in (wrapped, _tls_logging()):
        edited = text.replace(
            "\n",
            "\nLogging queue depth: 5\nNew feature is enabled\nfiltering statistics:\n",
        )
        assert runtime.parse("ios", "show logging", edited) == runtime.parse(
            "ios", "show logging", text
        )


def test_host_link_details(runtime: Muninn) -> None:
    """Inline link status and wrapped security flags belong to separate hosts."""
    text = _tls_logging().replace(",\n              link down),", ", link down),")
    text = text.replace(
        "link up),", "authentication disabled, encryption disabled, link up),"
    )
    hosts = runtime.parse("iosxe", "show logging", text)["trap_logging"]["hosts"]
    assert hosts["192.168.1.3"]["link_status"] == "down"
    assert hosts["192.168.1.3"]["message_lines_logged"] == 787
    assert hosts["10.64.69.167"]["authentication_disabled"] is True
    assert hosts["10.64.69.167"]["encryption_disabled"] is True


def test_syslog_address_in_two_vrfs(runtime: Muninn) -> None:
    """Counters and wrapped source VRFs stay with their own rows."""
    text = (
        _FIXTURES
        / "iosxe/show_logging/006_ipv6_trap_hosts_monitor_informational/input.txt"
    ).read_text()
    text = text.replace("::2  (MGMT)", "::1  (OPS)")
    name = "FourHundredGigabitEthernet1/0/1.100"
    text = text.replace(
        "Loopback0                       MGMT",
        f"{name}\n{'':40}MGMT\n        Loopback0",
    )
    result = runtime.parse("iosxe", "show logging", text)
    vrfs = result["trap_logging"]["vrfs"]
    assert vrfs["MGMT"]["2001:DB8::1"]["message_lines_logged"] == 5508
    assert vrfs["OPS"]["2001:DB8::1"]["message_lines_logged"] == 5509
    assert result["source_interfaces"] == [
        {"interface": name, "vrf": "MGMT"},
        {"interface": "Loopback0"},
    ]
    with pytest.raises(ParseError, match="MGMT"):
        runtime.parse("iosxe", "show logging", text.replace(name, "Loopback1"))


def test_logging_notices_and_sparse_details(runtime: Muninn) -> None:
    """A full name column, notices, and placeholders must not shift fields."""
    text = _tls_logging().replace("test      mnemonics", "long-name mnemonics")
    text = text.replace("39 message", "% Notice\nnot set message")
    text = text.replace("filtering enabled (0", "filtering enabled (-")
    text = text.replace("13 messages", "-- messages").replace(
        "1570 message", "N/A message"
    )
    text = text.replace("Trustpoint: tp1", "Trustpoint: not set")
    result = runtime.parse("ios", "show logging", "Time source is NTP\n" + text)
    assert (
        result["inactive_message_discriminators"]["long-name"]["pattern"] == "CONFIG_I"
    )
    assert "messages_logged" not in result["monitor_logging"]
    assert "filtering_messages_logged" not in result["buffer_logging"]
    assert "message_lines_logged" not in result["trap_logging"]
    host = result["trap_logging"]["hosts"]["10.64.69.167"]
    assert "message_lines_logged" not in host
    assert host["message_lines_rate_limited"] == 0
    assert "trustpoint" not in result["tls_profiles"]["syslog-tls-1"]


def test_persistent_options(runtime: Muninn) -> None:
    """Keep sizes aligned and refuse a second threshold or flag."""
    text = (
        _FIXTURES / "iosxe/show_logging/004_persistent_with_full_options/input.txt"
    ).read_text()
    text = text.replace("16384 bytes", "- bytes").replace("capacity 5", "capacity --")
    entry = runtime.parse("iosxe", "show logging", text)["persistent_logging"]
    assert "disk_space_bytes" not in entry and "threshold_capacity" not in entry
    assert entry["file_size_bytes"] == 8192 and entry["alert"] is True
    for duplicate in ("threshold capacity 7", "notify"):
        with pytest.raises(ParseError, match="Duplicate"):
            runtime.parse(
                "iosxe", "show logging", text.replace("notify", f"notify, {duplicate}")
            )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("tls port 6514", "tls port broken"),
        ("Log Buffer (32000 bytes):", "Log Buffer (bad bytes):"),
        ("Logging Source-Interface:       VRF Name:", "Logging to 192.0.2.1"),
        ("10.64.69.167", "192.168.1.3"),
        ("39 message lines logged", "bad message lines logged"),
        ("tls-profile: syslog-tls-1", "tls-profile:"),
        ("Vlan200", "tls-profile: orphan"),
        ("Profile Name: syslog_tls_1", "Trustpoint: orphan"),
        ("Profile Name: syslog_tls_1", "Profile Name: syslog-tls-1"),
        ("Trustpoint: tp1", "Trustpoint: tp1 extra"),
        ("TLS version: TLSv1.3", "TLS version:"),
        ("Profile Name: syslog_tls_1", "Profile Name:"),
        ("Vlan200", "Vlan200 MGMT extra"),
        (
            "test      mnemonics      drops    CONFIG_I",
            "test      mnemonics      drops",
        ),
    ],
)
def test_unreadable_logging_row(runtime: Muninn, old: str, new: str) -> None:
    """Reject malformed or orphan details and duplicate identifiers."""
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", "show logging", _tls_logging().replace(old, new))
    assert new in str(exc.value)


def test_framed_missing_call(runtime: Muninn) -> None:
    """The command echo and prompt do not make a missing call a data reply."""
    command = (
        "show platform hardware qfp active feature alg statistics sip l7data "
        "callid branch-2"
    )
    text = f"edge#{command}\r\nCannot find any l7data match this callid\r\nedge#"
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, text)
