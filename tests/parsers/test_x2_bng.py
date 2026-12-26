"""Edge cases for IOS-XE subscriber and tunnel reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError


def _capture(command: str, case: str) -> str:
    directory = Path(__file__).parent / "iosxe" / command.replace(" ", "_")
    return (directory / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("command", "case"),
    [
        ("show vpdn tunnel", "001_lac"),
        ("show l2tp session packets", "001_sessions"),
        ("show pppoe session", "002_vlan"),
        ("show subscriber session feature access-list", "001_generated"),
        ("show policy-map session out", "001_shaper"),
    ],
)
def test_malformed_row(runtime: Muninn, command: str, case: str) -> None:
    """A good row cannot hide an unreadable one."""
    output = _capture(command, case)
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, output + "\nunreadable row")


def test_tunnel_state_and_duplicate(runtime: Muninn) -> None:
    """Allow an idle peer without remote identifiers and reject duplicate IDs."""
    command = "show vpdn tunnel"
    output = _capture(command, "001_lac").replace("8656", "-").replace("est", "idle")
    tunnel = runtime.parse("iosxe", command, output)["tunnels"]["7658"]
    assert tunnel["state"] == "idle"
    assert "remote_tunnel_id" not in tunnel
    with pytest.raises(ParseError, match="Duplicate entry.*7658"):
        runtime.parse("iosxe", command, output + "\n" + output.strip().splitlines()[-1])


def test_multiple_sessions(runtime: Muninn) -> None:
    """The short detail form also accepts sessions with no policy section."""
    command = "show subscriber session detail"
    output = _capture("show subscriber session all", "003_partial")
    body = output[output.index("Type:") :]
    second = (
        body.partition("Policy information:")[0]
        .replace("915", "916")
        .replace("authen", "down")
    )
    sessions = runtime.parse("iosxe", command, body + second)["sessions"]
    assert sessions["916"]["state"] == "down"
    assert "policy" not in sessions["916"]
    with pytest.raises(ParseError, match="Duplicate entry.*915"):
        runtime.parse("iosxe", command, body + body)


@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("show l2tp tunnel", "%%No active L2TP tunnels"),
        ("show vpdn tunnel", "%%No active L2TP tunnels"),
        ("show l2tp session packets vcid 101", "%%No active L2TP tunnels"),
        (
            "show subscriber session all",
            "show subscriber session all\n\n%No active Subscriber Sessions",
        ),
    ],
)
def test_no_active_entries(runtime: Muninn, command: str, reply: str) -> None:
    """An empty reply has no printed totals."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, reply)
    body = reply.splitlines()[-1]
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, f"R1#{command}\r\n{body}\r\nR1#")


def test_vpdn_group_columns(runtime: Muninn) -> None:
    """VRF and remote name occupy distinct columns even with the same value."""
    command = "show vpdn group-select summary"
    output = _capture(command, "001_vrf")
    changed = output.replace("vg_ip3".ljust(30), "vg_ip3".ljust(26) + "lts1")
    result = runtime.parse("iosxe", command, changed)
    assert result["groups"]["vg_ip3"]["remote_name"] == "lts1"
    assert "vg_lts1_ip2" in result["vrfs"]["lts1"]


def test_counter_placeholders(runtime: Muninn) -> None:
    """A missing packet count leaves the following counters in place."""
    command = "show l2tp session packets"
    output = _capture(command, "001_sessions").replace("182805", "N/A   ")
    output = output.replace("tunnels 2", "tunnels -").replace("609164", "N/A   ")
    output = output.replace("182588712", "")
    result = runtime.parse("iosxe", command, output)
    entry = result["sessions"]["507155526"]
    assert "total_tunnels" not in result and "tunnel_id" not in entry
    assert "bytes_out" not in entry
    assert "pkts_in" not in entry
    assert entry["pkts_out"] == 183322


def test_released_vpdn(runtime: Muninn) -> None:
    """Keep the released parser's tolerance and its interface spelling."""
    output = _capture("show vpdn", "001_basic").replace(", - ", ", Vi2.1 ")
    result = runtime.parse("iosxe", "show vpdn", output + "\nextra heading")
    assert result["sessions"]["3542"]["interface"] == "Vi2.1"


def test_circuit_columns(runtime: Muninn) -> None:
    """An idle circuit can lack its interface without losing the unique ID."""
    command = "show l2tp"
    output = _capture(command, "001_circuit").replace("Gi0/0/0", " " * 7)
    row = runtime.parse("iosxe", command, output)["sessions"]["2409671146"]
    assert row["vcid"] == "101" and "circuit" not in row
    assert (row["state"], row["last_change"], row["unique_id"]) == (
        "est",
        "00:00:22",
        0,
    )


def test_sparse_tunnel(runtime: Muninn) -> None:
    """Keep the state when the remote name and final group are blank."""
    command = "show l2tp tunnel"
    output = _capture(command, "001_lac").replace("LAC", "   ").replace("airtel", "")
    row = runtime.parse("iosxe", command, output)["tunnels"]["11367"]
    assert row["state"] == "est" and "remote_name" not in row
    assert row["session_count"] == 16 and "vpdn_group" not in row


def test_pptp_placeholders(runtime: Muninn) -> None:
    """Read other endpoint values without a port or active count."""
    command = "show vpdn tunnel pptp all"
    output = _capture(command, "001_connecting").replace("1 active", "- active")
    output = output.replace("port 1723", "port not set")
    row = runtime.parse("iosxe", command, output)["tunnels"]["40512"]
    assert "active_sessions" not in row and "port" not in row["remote"]
    assert row["local"]["port"] == 0


def test_full_group_column(runtime: Muninn) -> None:
    """A full-width name must remain separate from either adjoining VRF."""
    command = "show vpdn group-select summary"
    name = "v" * 15
    output = _capture(command, "001_vrf").replace("vg_lts1_ip2    ", name)
    output += "\n" + output.splitlines()[-1].replace("lts1", "lts2")
    groups = runtime.parse("iosxe", command, output)["vrfs"]
    assert groups["lts1"][name] == groups["lts2"][name]


def test_sparse_pppoe(runtime: Muninn) -> None:
    """Blank VA and state columns must not consume a neighboring value."""
    command = "show pppoe session"
    output = (
        _capture(command, "001_client").replace("Vi2.1", " " * 5).replace("LCP", "")
    )
    rows = runtime.parse("iosxe", command, output)["sessions"]
    assert "state" not in rows["GigabitEthernet0/1/0"]["17658"]
    row = rows["GigabitEthernet0/1/1"]["16095"]
    assert row["state"] == "PTA" and "va" not in row


def test_pppoe_summary_columns(runtime: Muninn) -> None:
    """Read wrapped interfaces and right-aligned sparse counters."""
    command = "show pppoe summary"
    name = "HundredGigabitEthernet0/0/0.2222"
    output = _capture(command, "001_interfaces").replace(
        "GigabitEthernet0/1/0", name + "\n" + " " * 20
    )
    output = output.replace("1       1       0       0", "1               0", 1)
    rows = runtime.parse("iosxe", command, output)["interfaces"]
    assert rows[name] == {"total": 1, "fwded": 0}


def test_default_session_columns(runtime: Muninn) -> None:
    """Only reported lite counts and interfaces appear."""
    command = "show subscriber default-session"
    output = _capture(command, "001_lite").replace("GigabitEthernet0/3/0", "")
    assert runtime.parse("iosxe", command, output)["sessions"]["50"] == {
        "lite_sessions": 0
    }


def test_sparse_subscriber(runtime: Muninn) -> None:
    """Read blank identity, reference count, burst, and service ID independently."""
    command = "show subscriber session detailed"
    output = _capture(command, "002_policing").replace(
        "Identity: aaaa.bbbb.cccc", "Identity:"
    )
    output = output.replace("2 references", "N/A references").replace("1000", "    ")
    output = output.replace("-               Peruser", "                Peruser")
    row = runtime.parse("iosxe", command, output)["sessions"]["915"]
    assert (
        "identity" not in row and "references" not in row["policy"]["config_history"][0]
    )
    assert "normal_burst" not in row["policing"]["50"]
    assert row["policing"]["50"]["excess_burst"] == 2000
    assert "Peruser" in row["configuration_sources"]["USR"]


def test_redirect_source(runtime: Muninn) -> None:
    """Do not take the last word of a definition for an absent source."""
    command = "show subscriber session feature l4redirect"
    output = _capture(command, "001_dhcp").replace("L4_REDIRECT_V4", "")
    output = output.replace("to group V6_DASHBOARD", " " * 21)
    rules = runtime.parse("iosxe", command, output)["sessions"]["48"]["features"][
        "l4_redirect"
    ]
    assert rules["98"]["#1"] == {"cfg": "SVC", "definition": "to group V4_DASHBOARD"}
    assert rules["100"]["#1"] == {"cfg": "SVC", "source": "L4_REDIRECT_V6"}


def test_acl_columns(runtime: Muninn) -> None:
    """Split a full-width ACL name from the source and preserve a blank name."""
    command = "show subscriber session feature access-list"
    output = _capture(command, "001_generated")
    output = output.replace("subscriber_feature#285212685949     ", "A" * 36)
    output = output.replace("subscriber_feature#285212685950", " " * 31)
    acls = runtime.parse("iosxe", command, output)["sessions"]["138"]["features"][
        "per_user_acl"
    ]
    assert acls["0"]["acl_name"] == "A" * 36 and acls["0"]["source"] == "Peruser"
    assert "acl_name" not in acls["1"] and acls["1"]["source"] == "Peruser"


def test_wrapped_binding(runtime: Muninn) -> None:
    """Keep all bound interfaces on a policy whose name wraps."""
    command = "show policy-map type control subscriber binding dot1x_group"
    name = "dot1x_" + "x" * 50
    output = _capture(command, "001_interfaces").replace("dot1x_group", name + "\n")
    result = runtime.parse("iosxe", command.replace("dot1x_group", name), output)
    assert len(result["policy_maps"][name]) == 3


def test_optional_map_action(runtime: Muninn) -> None:
    """An absent action block differs from a malformed action."""
    command = (
        "show parameter-map type subscriber attribute-to-service name "
        "BUILTIN_DEVICE_TO_TEMPLATE"
    )
    output = _capture(command, "001_templates")
    action = "     20 interface-template IP_PHONE_INTERFACE_TEMPLATE"
    changed = output.replace("  Action(s):\n" + action, "", 1)
    maps = runtime.parse("iosxe", command, changed)["parameter_maps"]
    assert "actions" not in maps["BUILTIN_DEVICE_TO_TEMPLATE"]["10"]
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, output.replace(action, "unreadable row", 1))


def test_optional_packet_capture(runtime: Muninn) -> None:
    """Do not assign the following class's capture settings to this class."""
    command = "show policy-map type packet-service"
    output = _capture(command, "001_capture")
    changed = (
        output[: output.index("    capture")] + output[output.index("Policy Map", 1) :]
    )
    policies = runtime.parse("iosxe", command, changed)["policy_maps"]
    classes = policies["epc_policy_match_any_IPV6_test"]["classes"]
    assert "capture" not in classes["epc_class_match_any_IPV6_test"]


def test_missing_match(runtime: Muninn) -> None:
    """Omit placeholder matches while preserving other criteria."""
    command = "show policy-map session out"
    output = _capture(command, "001_shaper").replace(
        "Match: any", "Match: -\nMatch: any"
    )
    policies = runtime.parse("iosxe", command, output)["sessions"]["16"][
        "service_policies"
    ]
    assert policies["ShaperDT"]["classes"]["class-default"]["match"] == ["any"]
