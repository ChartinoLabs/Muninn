"""IOS-XE platform command variants and failures based on captured reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_WIRED = "show platform software wired-client"
_YANG = "show platform software yang-management process"
_SUDI = "show platform sudi certificate"
_URPF = "show platform software urpf fp active configuration ipv4 interface"


def _capture(command: str, case: str = "001") -> str:
    directory = command.replace(" ", "_").replace("/", "_").replace(":", "_")
    return next(
        (Path(__file__).parent / "iosxe" / directory).glob(f"{case}_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    ("command", "marker"),
    [
        ("show platform software subslot 0/0 module status", "FramerInt"),
        (f"{_URPF} TenGigabitEthernet0/0/0.1", "ACL:"),
        ("show platform software wccp web-cache counters", "Redirect Packets"),
        (f"{_WIRED} fp active", "0x105e6628"),
        (f"{_WIRED} switch active r0 id 0x1dab6a1f", "Dynamic policy template"),
        (f"{_YANG} state", "nesd"),
        (f"{_YANG} monitor", "2357"),
        ("show platform status", "Issuer:"),
        ("show platform storm-control mode", "PPS  "),
        ("show platform uplink", "TenGigabitEthernet"),
        ("show processes cpu platform sorted profile data", "Data plane"),
        (
            "show policy-firewall sessions platform v6-source-address "
            "2001:1:0:0:0:0:0:1",
            "Session ID",
        ),
    ],
)
def test_invalid_or_repeated_row(runtime: Muninn, command: str, marker: str) -> None:
    """Identify the offending row even in the middle of a report."""
    lines = _capture(command).splitlines()
    index = next(i for i, row in enumerate(lines) if marker in row)
    for extra in (lines[index], "broken row"):
        raw = "\n".join([*lines[:index], extra, *lines[index:]])
        with pytest.raises(ParseError) as error:
            runtime.parse("iosxe", command, raw)
        assert extra.strip() in str(error.value)


def test_wired_client_down(runtime: Muninn) -> None:
    """Keep an unfamiliar authentication state."""
    command = f"{_WIRED} switch active r0 id 0x1dab6a1f"
    raw = _capture(command)
    raw = raw.replace("L3 Auth", "Down").replace(": 0\n", ": N/A\n")
    entry = runtime.parse("iosxe", command, raw)["clients"]["0x1dab6a1f"]
    assert entry["authentication_state"] == "Down"
    assert "dynamic_policy_template" not in entry
    assert "vlan_id" not in entry


def test_wired_client_missing_columns(runtime: Muninn) -> None:
    """An absent MAC and trailing status leave the access columns in place."""
    command = f"{_WIRED} fp active"
    raw = _capture(command).replace("14a2.a0d4.0200 Yes Yes Done", "- No Yes")
    entry = runtime.parse("iosxe", command, raw)["clients"]["0x105e6628"]
    assert entry == {"fwd": "No", "open_access": "Yes"}


def test_cpu_profile_echo(runtime: Muninn) -> None:
    """Only strip a platform CPU command at the start of the report."""
    command = "show processes cpu platform sorted 1min profile control"
    raw = _capture(command)
    assert runtime.parse("iosxe", command, f"sw# {command}\n{raw}\nsw#") == (
        runtime.parse("iosxe", command, raw)
    )
    with pytest.raises(ParseError, match="show unexpected"):
        runtime.parse("iosxe", command, "show unexpected\n" + raw)


def test_sudi_legacy_text(runtime: Muninn) -> None:
    """Banner and footer lines have always been allowed around the PEM chain."""
    signed = _capture(f"{_SUDI} sign nonce 12345")
    raw = f"Switch#sh platform sudi certificate sign\n{signed}\nSwitch#"
    assert runtime.parse("iosxe", f"{_SUDI} sign", raw) == runtime.parse(
        "iosxe", f"{_SUDI} sign nonce 42", signed
    )


def test_sudi_chain(runtime: Muninn) -> None:
    """Only report the signature when the CLI prints one."""
    signed = _capture(f"{_SUDI} sign nonce 12345")
    chain = signed.partition("Signature version")[0]
    expected = runtime.parse("iosxe", f"{_SUDI} sign nonce 12345", signed)
    assert runtime.parse("iosxe", _SUDI, chain) == {
        "certificates": expected["certificates"]
    }


def test_unverified_forms(runtime: Muninn) -> None:
    """Keep forms with no source capture out of the registry."""
    detail = _capture(f"{_WIRED} switch active r0 id 0x1dab6a1f")
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", f"{_WIRED} active r0 id 0x1dab6a1f", detail)


def test_legacy_empty_label(runtime: Muninn) -> None:
    """Opting into duplicate checks must leave existing field readers alone."""
    command = "show ip nbar version"
    raw = _capture(command)
    assert runtime.parse("iosxe", command, "NBAR software version:\n" + raw) == (
        runtime.parse("iosxe", command, raw)
    )


def test_wired_client_alignment(runtime: Muninn) -> None:
    """Missing forwarding, access, or MAC fields must not move later cells."""
    command = f"{_WIRED} switch active f0"
    raw = _capture(command)
    for token, key in (
        ("Yes", "fwd"),
        ("No", "open_access"),
        ("001b.0c18.918d", "mac_address"),
    ):
        changed = raw.replace(token, " " * len(token), 1)
        entry = runtime.parse("iosxe", command, changed)["clients"]["0x13151bdb"]
        assert key not in entry
        assert entry["status"] == "Done"
    command = f"{_WIRED} r0"
    raw = _capture(command).replace("Yes    No", "Yes")
    assert (
        "open_access"
        not in runtime.parse("iosxe", command, raw)["clients"]["0x15be62c3"]
    )


def test_subslot_placeholders(runtime: Muninn) -> None:
    """Omit missing counters and keep neighboring columns and text states."""
    command = "show platform software subslot 0/0 module status"
    raw = (
        _capture(command)
        .replace("46468K", "--")
        .replace("100%", "N/A")
        .replace("10258", "-")
        .replace("146m", "    ")
        .replace("[cisco_fortitude]", "")
        .replace("55317", "-")
        .replace("205235", "--")
        .replace("5917008", "-")
        .replace("65276", "Idle")
    )
    result = runtime.parse("iosxe", command, raw)
    assert "used_kb" not in result["memory"]
    assert "idle_percent" not in result["cpu"]
    assert "last_pid" not in result["load_average"]
    process = result["processes"]["158"]
    assert "command" not in process and "vsz" not in process
    assert process["memory_percent"] == 246
    assert "counts" not in result["interrupts"]["7"]
    assert "ctxt" not in result["system_status"]
    assert "size" not in result["klm_modules"]["klm_mmap"]
    assert result["qnode_status"] == "Idle"
    assert "interrupts" not in runtime.parse(
        "iosxe", command, raw.partition("Interrupts")[0]
    )


def test_urpf_sparse_interface(runtime: Muninn) -> None:
    """Preserve the printed flags and binding across blanks and wraps."""
    command = f"{_URPF} TenGigabitEthernet0/0/0.1"
    raw = _capture(command).replace("44", "  ").replace("ACL: 20", "ACL:")
    family = runtime.parse("iosxe", command, raw)["address_families"]["IPv4"]
    assert family["interfaces"]["TenGigabitEthernet0/0/0."] == {
        "flags": ["allow-self-ping", "via-any"],
        "acl_binding_aom_id": 3026,
    }
    raw = _capture(command).replace(".  44", ".100\n                          44")
    family = runtime.parse("iosxe", command, raw)["address_families"]["IPv4"]
    assert family["interfaces"]["TenGigabitEthernet0/0/0.100"]["index"] == 44


def test_yang_sparse_state(runtime: Muninn) -> None:
    """Keep status separate from state when either is absent."""
    command = f"{_YANG} state"
    raw = (
        _capture(command)
        .replace("Running", "       ", 1)
        .replace(
            "syncfd               Running             Active",
            "syncfd               Idle",
        )
        .replace("dmiauthd", "a-long-management-process\n        ")
    )
    processes = runtime.parse("iosxe", command, raw)["processes"]
    assert processes["nesd"] == {"state": "Active"}
    assert processes["syncfd"] == {"status": "Idle"}
    assert processes["a-long-management-process"]["state"] == "Active"
    console = _capture(command, "004").replace("Running", "       ", 1)
    assert runtime.parse("iosxe", command, console)["processes"]["nesd"] == {
        "state": "Active"
    }


def test_yang_sparse_monitor(runtime: Muninn) -> None:
    """Keep the percentages aligned when a wide RSS is blank."""
    command = f"{_YANG} monitor"
    raw = (
        _capture(command)
        .replace("224620", "      ")
        .replace("21:44:31", "", 1)
        .replace(
            "confd-startup.s  2361", "a-long-management-process\n                 2361"
        )
    )
    processes = runtime.parse("iosxe", command, raw)["processes"]
    assert processes["2357"] == {
        "command": "confd",
        "state": "S",
        "vsz": 1969908,
        "cpu_percent": 0.4,
        "memory_percent": 2.8,
    }
    assert processes["2361"]["command"] == "a-long-management-process"
    with pytest.raises(ParseError, match="nan"):
        runtime.parse("iosxe", command, raw.replace("0.4", "nan"))


def test_sparse_platform_status(runtime: Muninn) -> None:
    """A component can be present without a reported status."""
    command = "show platform status"
    raw = _capture(command).replace("Not present", "Unknown")
    assert runtime.parse("iosxe", command, raw)["components"]["Linecard"] == {}


def test_missing_storm_counts(runtime: Muninn) -> None:
    """Retain tracked counts when the observed block is absent."""
    command = "show platform storm-control mode"
    raw = _capture(command).partition("\n")[2].partition("Observed entry counts:")[0]
    result = runtime.parse("iosxe", command, raw)
    assert result == {
        "tracked_rate_mode": "PPS",
        "tracked_entry_counts": {"percentage": 0, "bps": 0, "pps": 23},
    }


def test_uplink_status_alignment(runtime: Muninn) -> None:
    """A missing status must not consume the next interface."""
    command = "show platform uplink"
    raw = _capture(command).replace(
        "  Up", "\nTe1/0/1 Down\nTenGigabitEthernet4/0/7\n                         Idle"
    )
    assert runtime.parse("iosxe", command, raw)["uplink_ports"] == {
        "TenGigabitEthernet4/0/6": {},
        "TenGigabitEthernet1/0/1": {"status": "Down"},
        "TenGigabitEthernet4/0/7": {"status": "Idle"},
    }


def test_partial_firewall_session(runtime: Muninn) -> None:
    """Parse a wrapped session with a missing port and application."""
    command = (
        "show policy-firewall sessions platform v6-source-address 2001:1:0:0:0:0:0:1"
    )
    raw = (
        _capture(command)
        .replace("2001:1::1 128", "2001:db8:1:2:3:4:5:6\n  --")
        .replace("58 (0:0) (0x3:icmp)", "icmp (0:0)")
        .replace("[sd] 3046618007", "[]")
    )
    assert runtime.parse("iosxe", command, raw)["sessions"]["0x00000002"] == {
        "source_address": "2001:db8:1:2:3:4:5:6",
        "destination_address": "2001:2::2",
        "destination_port": 7993,
        "protocol": "icmp",
        "id_pair": [0, 0],
    }


def test_empty_firewall_sessions(runtime: Muninn) -> None:
    """The captured destination-port reply ends at the legend."""
    command = "show policy-firewall sessions platform destination-port 0"
    reply = (
        "Show policy-firewall sessions platform destination-port 0\n"
        "--show platform hardware qfp active feature firewall datapath scb "
        "any any any 0 any all any --\n"
        "[s=session  i=imprecise channel c=control channel  d=data channel "
        "u=utd inspect A/D=appfw action allow/deny]\n"
    )
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", command, reply)
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse("iosxe", command, reply + "broken row")
