"""Exercise IOS-XE AAA and classifier variants using captured output."""

import json
from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"


@pytest.mark.parametrize(
    ("fixture", "prefix"),
    [
        ("show_aaa_memory/001_allocators", "AAA Acct Rec ch"),
        ("show_aaa_user_all/001_in_use", "7F0DC20E8290"),
        ("show_archive_log_config_all/001_session", "97"),
        ("show_device_classifier_attached_detail/001_profiles", "0476.b0d7.9102"),
        ("show_fqdn_database/001_cached", "4.1.1.24"),
        ("show_ip_admission_cache/001_global", "Client Mac"),
        ("show_ldap_server_all/001_statistics", "Total compare"),
    ],
)
def test_bad_rows(runtime: Muninn, fixture: str, prefix: str) -> None:
    """Fail on a duplicate key or unreadable row in a populated section."""
    folder = _ROOT / fixture
    command = folder.parent.name.replace("_", " ")
    output = (folder / "input.txt").read_text()
    row = next(s for s in output.splitlines() if s.strip().startswith(prefix))
    for extra, error in [(row, "Duplicate"), ("bad row", "bad row")]:
        with pytest.raises(ParseError, match=error):
            runtime.parse("iosxe", command, output.replace(row, row + "\n" + extra, 1))


def test_shared_output(runtime: Muninn) -> None:
    """Route a MAC lookup to the same table as the interface query."""
    case = (
        _ROOT
        / "show_device_classifier_attached_interface_GigabitEthernet1_0_24/001_phone"
    )
    command = "show device classifier attached mac-address 001b.0c18.918d"
    result = runtime.parse("iosxe", command, (case / "input.txt").read_text())
    assert result == json.loads((case / "expected.json").read_text())


def test_unavailable_ldap_server(runtime: Muninn) -> None:
    """Keep a new state with a missing timer and no statistics block."""
    raw = (_ROOT / "show_ldap_server_all/001_statistics/input.txt").read_text()
    output = raw.split("---")[0].replace("ALIVE", "DOWN").replace(":30", ":N/A")
    output = output.replace("Mins        :0", "Mins        :never")
    server = runtime.parse("iosxe", "show ldap server all", output)["servers"][
        "Test-LDAP"
    ]
    assert server["deadtime_minutes"] == "never"
    assert server["state"] == "DOWN"
    assert "request_timeout" not in server
    assert "statistics" not in server


def test_client_vrfs(runtime: Muninn) -> None:
    """Preserve clients sharing a MAC in different VRFs."""
    raw = (_ROOT / "show_ip_admission_cache/001_global/input.txt").read_text()
    row = raw.splitlines()[-1].replace("Global", "blue").replace("AUTHC_FAIL", "Idle")
    raw = raw.replace("Legend:\n  ^ - Sleeping Client\n", "")
    row = row.replace("101.1.0.2", "").replace("Method Webauth", "Method ")
    result = runtime.parse("iosxe", "show ip admission cache", raw + "\n" + row)
    assert result["vrfs"]["Global"]["000c.2911.69b9"]["state"] == "AUTHC_FAIL"
    assert result["vrfs"]["blue"]["000c.2911.69b9"] == {"ipv6": "::", "state": "Idle"}


def test_aaa_placeholders(runtime: Muninn) -> None:
    """Keep other reported totals and recognize a multiword placeholder."""
    raw = (_ROOT / "show_aaa_memory/001_allocators/input.txt").read_text()
    result = runtime.parse("iosxe", "show aaa memory", raw.replace("408 Kb", "- Kb"))
    assert "total_allocated_kb" not in result
    assert result["total_allocated_bytes"] == 418356
    raw = (_ROOT / "show_aaa_fqdn_all/001_radius/input.txt").read_text()
    output = raw.replace("11.15.24.213", "not set")
    result = runtime.parse("iosxe", "show aaa fqdn all", output)
    assert result["fqdns"]["fqdnname"]["ipv4_addresses"] == []


@pytest.mark.parametrize(
    ("case", "before", "after"),
    [
        ("show_aaa_user_all/001_in_use", "CALL START", "bad row"),
        ("show_aaa_fqdn_all/001_radius", "11.15.24.213", "bad row"),
        (
            "show_device-sensor_details/001_registered",
            "CDP             None",
            "bad  row",
        ),
        ("show_fqdn_database/001_cached", "67/100", "invalid"),
        ("authentication_display_config-mode/001_new_style", "new-style", "N/A"),
    ],
)
def test_invalid_values(runtime: Muninn, case: str, before: str, after: str) -> None:
    """Include the malformed row in the error."""
    folder = _ROOT / case
    raw = (folder / "input.txt").read_text().replace(before, after, 1)
    with pytest.raises(ParseError, match=after):
        runtime.parse("iosxe", folder.parent.name.replace("_", " "), raw)


def test_archive_session(runtime: Muninn) -> None:
    """Keep the terminal even when the user and session are blank."""
    raw = (_ROOT / "show_archive_log_config_all/001_session/input.txt").read_text()
    output = raw.replace("1           vty0@", "                @", 1)
    result = runtime.parse("iosxe", "show archive log config all", output)
    assert result["entries"]["97"] == {
        "line": "vty0",
        "logged_command": "logging enable",
    }
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", "show archive log config bogus", raw)


def test_partial_aaa_user(runtime: Muninn) -> None:
    """Keep the attribute value and timer text when other fields are missing."""
    raw = (_ROOT / "show_aaa_user_all/001_in_use/input.txt").read_text()
    output = raw.replace("(408) 4", "(-) N/A").replace(
        "interval = 0", "interval = never"
    )
    output = output.replace("service=LOGIN", "service=not set")
    user = runtime.parse("iosxe", "show aaa user all", output)["users"]["13"]
    attr = user["records"]["NET"]["attributes"]["7F0DC20E8250"]
    assert attr["value"] == 4003 and "id" not in attr and "length" not in attr
    assert "service" not in user["authentication"]
    assert user["accounting"]["update_interval"] == "never"


def test_classifier_columns(runtime: Muninn) -> None:
    """A blank type, wrapped port, or full profile leaves adjacent names intact."""
    raw = (
        _ROOT / "show_device_classifier_attached_detail/001_profiles/input.txt"
    ).read_text()
    output = raw.replace("0      M   Max Type", " " * 19).replace(
        "1/0/2 ", "1/0/2\n ", 1
    )
    output = output.replace("Un-Classified Device         ", "A" * 28 + " ")
    output = output.replace("CL M", "    ").replace("cisco C9300-24UXB", "")
    ports = runtime.parse("iosxe", "show device classifier attached detail", output)[
        "interfaces"
    ]
    app = ports["AppGigabitEthernet1/0/2"]["0002.0304.0506"]
    assert app == {"cert": 0, "profile_name": "A" * 28, "device_name": "Unknown Device"}
    client = ports["TenGigabitEthernet1/0/3"]["0476.b0d7.9102"]
    assert "proto" not in client and "device_name" not in client
    assert client["profile_name"] == "DEVICE_TYPE_B"


def test_custom_profile_columns(runtime: Muninn) -> None:
    """Distinguish a missing ID from a missing mCon."""
    raw = (
        _ROOT / "show_device_classifier_profile_type_custom/001_profiles/input.txt"
    ).read_text()
    output = raw.replace("0     0", "      7", 1).replace("0     0", "2")
    output = output.replace("Valid     Custom", "          Custom", 1)
    output = output.replace("Custom      DEVICE_TYPE_B", "            DEVICE_TYPE_B")
    profiles = runtime.parse(
        "iosxe", "show device classifier profile type custom", output
    )["profiles"]
    assert profiles["DEVICE_TYPE_A"] == {"type": "Custom", "id": "7"}
    assert profiles["DEVICE_TYPE_B"] == {"valid": "Valid", "mcon": 2}


def test_sparse_cache(runtime: Muninn) -> None:
    """Keep the TTL and match in their columns after a long address wraps."""
    raw = (_ROOT / "show_fqdn_database/001_cached/input.txt").read_text()
    addr = "2001:db8:abcd:1234:5678:90ab:cdef:1234"
    output = raw.replace("2001:db8:4:1::1/64", addr + "\n", 1)
    output = output.replace("67/100", " " * 6, 1).replace("72/100       2", "72/100")
    cache = runtime.parse("iosxe", "show fqdn database", output)["fqdns"][
        "*.msft404.com"
    ]
    assert cache["IPv4"]["4.1.1.24"] == {"matched_fqdn": 1}
    assert cache["IPv6"][addr] == {"ttl": "72/100"}


def test_autoinstall_placeholders(runtime: Muninn) -> None:
    """Keep events and family status when a code or AutoIP state is absent."""
    raw = (_ROOT / "show_auto_inst_trace/001_startup/input.txt").read_text()
    events = runtime.parse("iosxe", "show auto inst trace", raw.replace("351]", "-]"))[
        "events"
    ]
    assert "code" not in events["1"] and events["1"]["message"].startswith("IPv6 RA")
    raw = (_ROOT / "show_auto_install_stat/001_aborted_ipv6/input.txt").read_text()
    status = runtime.parse("iosxe", "show auto install stat", raw.replace("FAIL", "-"))
    assert "auto_ip_status" not in status
    assert status["address_families"]["IPv6"]["status"] == "Aborted"


def test_smart_port_columns(runtime: Muninn) -> None:
    """Keep macro descriptions together and allow a blank last column."""
    raw = (_ROOT / "show_macro_auto_interface/001_mixed/input.txt").read_text()
    output = raw.replace("None", "    ", 1).replace("Gi0/0", "GigabitEthernet0/0\n")
    output = output.replace(
        "TRUE              None        No Macro Applied", "Idle              CDP", 1
    )
    ports = runtime.parse("iosxe", "show macro auto interface", output)["interfaces"]
    assert ports["VLAN1"] == {
        "auto_smart_port": True,
        "macro_description": "No Macro Applied",
    }
    assert ports["GigabitEthernet0/0"] == {"auto_smart_port": "Idle", "fallback": "CDP"}
