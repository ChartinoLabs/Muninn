"""Edge cases for NX-OS switching and security output."""

from pathlib import Path

import pytest

from muninn import FeatureNotEnabledError, Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    folder = Path(__file__).parent / "nxos" / command.replace(" ", "_")
    return next(folder.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        "show spanning-tree detail",
        "show spanning-tree mst detail",
        "show spanning-tree summary",
        "show spanning-tree issu-impact",
        "show dot1x all details",
        "show dot1x all statistics",
        "show dot1x all summary",
        "show macsec mka session",
        "show macsec mka session details",
        "show macsec mka summary",
        "show macsec policy",
        "show macsec secy statistics",
        "show ip dhcp snooping statistics",
        "show monitor session 2",
        "show cts interface all",
        "show cts interface brief",
    ],
)
def test_unreadable_row(runtime: Muninn, command: str) -> None:
    """A good row cannot mask a subsequent parse error."""
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("nxos", command, _capture(command) + "\nunreadable row\n")


def test_multiple_clients(runtime: Muninn) -> None:
    """Retain distinct clients, accept new states, and reject duplicate keys."""
    command = "show dot1x all summary"
    output = _capture(command)
    row = output.strip().splitlines()[-1]
    other = row.replace("3F:3F", "3F:40").replace("AUTHORIZED", "DOWN")
    result = runtime.parse("nxos", command, output + "\n" + other)
    clients = result["interfaces"]["Ethernet102/1/6"]["clients"]
    assert clients["0E:BE:EF:FF:3F:40"]["status"] == "DOWN"
    assert len(clients) == 2
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("nxos", command, output + "\n" + row)


def test_dhcp_messages(runtime: Muninn) -> None:
    """Handle a missing counter and reject the unverified VLAN form."""
    command = "show ip dhcp snooping statistics"
    output = _capture(command).replace("242217", "N/A", 1)
    result = runtime.parse("nxos", command, output)
    assert result["message_types"]["Discover"] == {"tx": 242217, "drops": 0}
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", command + " vlan 10", output)


def test_secy_interface(runtime: Muninn) -> None:
    """Preserve rate units and skip counters unsupported by the module."""
    command = "show macsec secy statistics"
    output = _capture(command).split("Interface Ethernet1/97/2")[0]
    output = output.replace("0 bps", "1083 bps", 1).replace(
        "Pkts: 0", "Pkts: N/A (N9K-X9736C-FX not supported)", 1
    )
    result = runtime.parse("nxos", command + " interface Eth1/97/1", output)
    rx = result["interfaces"]["Ethernet1/97/1"]["interface_rx"]
    assert "unicast_uncontrolled_pkts" not in rx
    assert rx["input_rate_for_uncontrolled_pkts_pps"] == 0
    assert rx["input_rate_for_uncontrolled_pkts_bps"] == 1083
    with pytest.raises(ParserNotFoundError):
        runtime.parse("nxos", command + " interface Eth1/97/1 | begin SECY", output)


@pytest.mark.parametrize(
    "suffix",
    [
        "mka session",
        "mka session interface Eth1/97/1 details",
        "mka summary",
        "secy statistics",
    ],
)
def test_macsec_shutdown(runtime: Muninn, suffix: str) -> None:
    """Only a whole shutdown reply signals a disabled feature."""
    command = "show macsec " + suffix
    divider = "-" * 35
    reply = f"# {command}\n{divider}\nMacsec is shutdown\n{divider}\n#"
    with pytest.raises(FeatureNotEnabledError):
        runtime.parse("nxos", command, reply)
    with pytest.raises(ParseError):
        runtime.parse("nxos", command, reply + "\nunreadable")


def test_partial_mka_session(runtime: Muninn) -> None:
    """A session can be down without a peer status block."""
    command = "show macsec mka session details"
    output = _capture(command).split("Peer Status:")[0].replace("INITIALIZING", "DOWN")
    port = runtime.parse("nxos", command, output)["interfaces"]["Ethernet1/97/1"]
    assert port["session_status"] == "DOWN"
    assert "peers" not in port


def test_corrupt_mka_total(runtime: Muninn) -> None:
    """Require a separator after a session count label."""
    command = "show macsec mka session"
    output = _capture(command).replace(" : 2", "")
    with pytest.raises(ParseError, match="Total Number of Sessions"):
        runtime.parse("nxos", command, output)


def test_repeated_counter(runtime: Muninn) -> None:
    """A repeated rate with identical units cannot replace an earlier count."""
    command = "show macsec secy statistics"
    output = _capture(command).replace("0 bps", "1 pps", 1)
    with pytest.raises(ParseError, match="Duplicate.*1 pps"):
        runtime.parse("nxos", command, output)


def test_cts_assignment_without_propagation(runtime: Muninn) -> None:
    """Both words of the assignment stay together on a wrapped row."""
    command = "show cts interface brief"
    output = (
        _capture(command)
        .replace("Disabled", "")
        .replace("Eth4/1", "Ethernet101/1/1\r\n      ")
    )
    port = runtime.parse("nxos", command, output)["interfaces"]["Ethernet101/1/1"]
    assert port["sgt_assignment"] == "Not Trusted"
    assert "propagate_sgt" not in port


def test_dot1x_partial_summary(runtime: Muninn) -> None:
    """Distinguish an empty client column from an empty status."""
    command = "show dot1x all summary"
    output = (
        _capture(command).replace("none", "    ").rstrip().removesuffix("AUTHORIZED")
    )
    ports = runtime.parse("nxos", command, output)["interfaces"]
    assert ports["Ethernet1/1"] == {"pae": "AUTH", "status": "AUTHORIZED"}
    assert ports["Ethernet102/1/6"]["clients"]["0E:BE:EF:FF:3F:3F"] == {"pae": "AUTH"}
    output = (
        _capture(command).replace("AUTH   0E", "       0E").replace("AUTHORIZED", "--")
    )
    ports = runtime.parse("nxos", command, output)["interfaces"]
    assert "0E:BE:EF:FF:3F:3F" in ports["Ethernet102/1/6"]["clients"]


def test_dot1x_no_reauth(runtime: Muninn) -> None:
    """Never has meaning as a time to reauthenticate."""
    command = "show dot1x all details"
    output = _capture(command).replace(
        "TimeToNextReauth = 17", "TimeToNextReauth = never"
    )
    clients = runtime.parse("nxos", command, output)["interfaces"]["Ethernet1/2"][
        "clients"
    ]
    assert clients["54:BE:EF:FF:E5:E5"]["time_to_next_reauth"] == "never"


def test_mka_summary_alignment(runtime: Muninn) -> None:
    """Missing cipher and fallback cells cannot move the policy or keychain."""
    command = "show macsec mka summary"
    output = _capture(command).replace("No Cipher", " " * 9).replace("no keychain", "")
    output = output.replace("Test-KC2" + " " * 25, "A" * 32 + " B")
    ports = runtime.parse("nxos", command, output)["interfaces"]
    assert ports["Ethernet1/97/1"] == {
        "status": "Init",
        "key_server": "Yes",
        "macsec_policy": "Test-MP1",
        "keychain": "Test-KC1",
    }
    assert ports["Ethernet1/97/2"]["keychain"] == "A" * 32
    assert ports["Ethernet1/97/2"]["fallback_keychain"] == "B"


def test_mka_session_alignment(runtime: Muninn) -> None:
    """Handle missing server and authentication fields independently."""
    command = "show macsec mka session"
    output = _capture(command).replace("Yes", "   ", 1).replace("PRIMARY-PSK", "", 1)
    output = output.replace("Secured ", "Pending rekey ", 1).replace("PRIMARY-PSK", "")
    ports = runtime.parse("nxos", command, output)["interfaces"]
    assert "key_server" not in ports["Ethernet1/97/1"]
    assert "auth_mode" not in ports["Ethernet1/97/1"]
    assert ports["Ethernet1/97/2"]["status"] == "Pending rekey"


def test_policy_alignment(runtime: Muninn) -> None:
    """A blank window leaves the offset in its original column."""
    command = "show macsec policy"
    output = (
        _capture(command)
        .replace("100000", " " * 6)
        .replace("system-default-macsec-policy     ", "A" * 32 + "\n" + " " * 33)
    )
    policies = runtime.parse("nxos", command, output)["policies"]
    assert "window" not in policies["MP1"]
    assert policies["MP1"]["offset"] == 30
    assert policies["A" * 32]["priority"] == 16


def test_secy_missing_rate(runtime: Muninn) -> None:
    """A unitless placeholder supplies neither rate."""
    command = "show macsec secy statistics"
    output = _capture(command).replace("0 pps", "N/A", 1)
    rx = runtime.parse("nxos", command, output)["interfaces"]["Ethernet1/97/1"][
        "interface_rx"
    ]
    assert "input_rate_for_uncontrolled_pkts_pps" not in rx
    assert rx["input_rate_for_uncontrolled_pkts_bps"] == 0


def test_monitor_feature_alignment(runtime: Muninn) -> None:
    """A blank Enabled cell can precede a populated module column."""
    command = "show monitor session 2"
    output = _capture(command).replace(
        "MTU-Trunc     No", "MTU-Trunc               -       3"
    )
    features = runtime.parse("nxos", command, output)["sessions"]["2"]["features"]
    assert features["MTU-Trunc"] == {"modules_supported": [3]}
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("nxos", command, output.replace("MTU-Trunc", "unreadablefeature"))


def test_partial_counters(runtime: Muninn) -> None:
    """Blank and multiword placeholders leave later counters in place."""
    command = "show ip dhcp snooping statistics"
    output = (
        _capture(command).replace("242217", " " * 6, 1).replace("242217", "not set")
    )
    assert runtime.parse("nxos", command, output)["message_types"]["Discover"] == {
        "drops": 0
    }


def test_partial_stp_summary(runtime: Muninn) -> None:
    """The instance count and individual counters can be absent."""
    command = "show spanning-tree summary"
    output = (
        _capture(command).replace("1 mst", "- mst").replace("1         0", " " * 11, 1)
    )
    data = runtime.parse("nxos", command, output)
    assert "total_instances" not in data["summary"]
    assert data["instances"]["MST0000"] == {
        "learning": 0,
        "forwarding": 0,
        "stp_active": 1,
    }


def test_missing_stp_numbers(runtime: Muninn) -> None:
    """Keep the port and other timers when numeric fields are placeholders."""
    command = "show spanning-tree detail"
    output = _capture(command).replace("Port 4125", "Port --")
    tree = runtime.parse("nxos", command, output)["instances"]["MST0000"]
    assert "port_num" not in tree["ports"]["Port-channel30"]
    command = "show spanning-tree mst detail"
    output = _capture(command).replace("hello time 10", "hello time N/A")
    tree = runtime.parse("nxos", command, output)["instances"]["MST0"]
    assert "hello_time" not in tree["operational"]
    assert tree["configured"]["forward_delay"] == 30


def test_issu_missing_outcome(runtime: Muninn) -> None:
    """A missing outcome cannot move a finding to the next check."""
    command = "show spanning-tree issu-impact"
    output = (
        _capture(command)
        .replace("Criteria 1 PASSED!!", "")
        .replace("PASSED!!", "- !!", 1)
    )
    criteria = runtime.parse("nxos", command, output)["criteria"]
    assert criteria["1"]["finding"] == "No Active Topology change Found!"
    assert "status" not in criteria["1"] and "status" not in criteria["2"]
    assert criteria["3"]["status"] == "PASSED"


def test_duplicate_clientless_row(runtime: Muninn) -> None:
    """Two partial rows for the same clientless port cannot be merged."""
    command = "show dot1x all summary"
    output = _capture(command)
    row = next(line for line in output.splitlines() if "none" in line)
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse(
            "nxos",
            command,
            output + "\n" + row.replace("AUTH", "-", 1).replace("AUTHORIZED", "--"),
        )


def test_stp_reason_wrap(runtime: Muninn) -> None:
    """Keep the word boundary if a reason wraps at a space."""
    command = "show spanning-tree detail"
    output = _capture(command).replace(
        "Assuran\nce Inconsistent", "Assurance \r\nInconsistent"
    )
    output = output.replace("vPC Peer-link", "--")
    tree = runtime.parse("nxos", command, output)["instances"]["MST0000"]
    port = tree["ports"]["Port-channel30"]
    assert port["extra_status"].startswith("Bridge Assurance Inconsistent")
    assert "annotation" not in port


def test_issu_missing_role(runtime: Muninn) -> None:
    """Keep the same non-edge port separate across two instances."""
    command = "show spanning-tree issu-impact"
    path = (
        Path(__file__).parent
        / "nxos"
        / "show_spanning-tree_issu-impact"
        / "002_non_edge"
    )
    output = (path / "input.txt").read_text()
    row = next(line for line in output.splitlines() if "Ethernet1/21" in line)
    other = row.replace("Desg", "    ").replace("FWD", "NEW").removesuffix("0") + "1"
    result = runtime.parse("nxos", command, output.replace(row, row + "\n" + other))
    instances = result["non_edge_ports"]["Ethernet1/21"]["1"]
    assert instances["0"]["role"] == "Desg"
    assert instances["1"] == {"status": "NEW", "tree_type": "MST"}
