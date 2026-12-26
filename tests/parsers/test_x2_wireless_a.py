"""Wireless controller edge cases based on captured reports."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"


def _capture(case: str) -> str:
    return (_ROOT / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "start"),
    [
        ("show_ap_summary/001_registered", "AP002C."),
        ("show_ap_dot11_dual-band_summary/001_slots", "aa-test-4800"),
        ("show_wireless_fabric_summary/001_nodes", "default-control-plane"),
        ("show_wireless_client_summary/002_exclusions", "58bf.eaff.aa71"),
        ("show_wireless_stats_client_delete_reasons/001_sources", "No Operation"),
        ("show_wireless_client_mac_0017.7c9a.703e_detail/001_psk", "Client State :"),
    ],
)
def test_bad_row(runtime: Muninn, case: str, start: str) -> None:
    """Include the offending row in duplicate and unreadable row errors."""
    command = case.split("/")[0].replace("_", " ")
    text = _capture(case)
    row = next(line for line in text.splitlines() if line.startswith(start))
    for extra in (row, "broken row"):
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", command, text.replace(row, row + "\n" + extra, 1))
        assert extra.strip() in str(exc.value)


def test_down_control_node(runtime: Muninn) -> None:
    """A new state and an absent key leave both nodes addressable."""
    text = _capture("show_wireless_fabric_summary/001_nodes")
    text = text.replace("099fff", "--", 1).replace("Up", "Down awaiting peer", 1)
    result = runtime.parse("iosxe", "show wireless fabric summary", text)
    nodes = result["control_plane"]["default-control-plane"]
    assert nodes["10.10.90.16"] == {"status": "Down awaiting peer"}
    assert nodes["10.10.90.22"]["status"] == "Up"


def test_client_timer_and_signal(runtime: Muninn) -> None:
    """A missing signal measurement leaves the timer and noise ratio intact."""
    text = _capture("show_wireless_client_mac_0017.7c9a.703e_detail/001_psk")
    text = text.replace("-49 dBm", "N/A")
    result = runtime.parse(
        "iosxe", "show wireless client mac 0017.7c9a.703e detail", text
    )
    assert result["session_timeout"] == {"seconds": 1800, "remaining_seconds": 795}
    assert "radio_signal_strength_indicator_dbm" not in result["client_statistics"]
    assert result["client_statistics"]["signal_to_noise_ratio_db"] == 48


def test_policy_command(runtime: Muninn) -> None:
    """A profile argument cannot swallow a pipe or override the printed name."""
    text = _capture(
        "show_wireless_profile_policy_detailed_lizzard_Fabric_F_90c67354/001_fabric"
    )
    command = "show wireless profile policy detailed lab_profile"
    result = runtime.parse("iosxe", command, text)
    assert result["policy_profile_name"] == "lizzard_Fabric_F_90c67354"
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + "|include", text)


@pytest.mark.parametrize(
    ("case", "cell", "path"),
    [
        ("show_ap_summary/001_registered", "US", "aps/AP002C.C862.E708/country"),
        (
            "show_ap_summary/003_dual_stack",
            " -D ",
            "aps/AP002A.1087.CA0A/regulatory_domain",
        ),
        ("show_ap_rf-profile_summary/001_bands", "Up", "rf_profiles/Custom-RF_a/state"),
        (
            "show_ap_dot11_5ghz_summary/002_pages",
            "(36)*",
            "aps/ab-1-test-4800/1/channel",
        ),
        (
            "show_ap_dot11_dual-band_summary/001_slots",
            "(6)*",
            "aps/aa-test-4800/0/channel",
        ),
        (
            "show_ap_dot11_dual-band_summary/001_slots",
            "Local",
            "aps/aa-test-4800/0/mode",
        ),
        (
            "show_wireless_client_summary/002_exclusions",
            "b80-61-cap20",
            "excluded_clients/58bf.eaff.aa71/ap_name",
        ),
        ("show_ap_tag_summary/001_pages", "Standard", "aps/b25a-13-cap10/rf_tag_name"),
        ("show_ap_status/001_modes", "US", "aps/AP002C.C862.E708/country"),
        ("show_ap_image/001_images", "8.3.15.109", "aps/wsimap-0001/backup_image"),
        (
            "show_wireless_interface_summary/002_ipv6",
            "d4c9.3ce6.b854",
            "interfaces/GigabitEthernet0/mac_address",
        ),
        (
            "show_wireless_cts_summary/001_modes",
            "0",
            "local_mode/default-policy-profile/default_sgt",
        ),
        (
            "show_wireless_fabric_client_summary/001_wlan",
            "MAB",
            "fabric_clients/58bf.eaff.f162/method",
        ),
        (
            "show_wireless_fabric_summary/001_nodes",
            "099fff",
            "control_plane/default-control-plane/10.10.90.16/key",
        ),
        (
            "show_wireless_client_summary/002_exclusions",
            "MAB",
            "clients/58bf.eaff.6ba5/method",
        ),
        (
            "show_wireless_mobility_ap-list/001_self",
            "Self",
            "aps/b80-72-cap30/learnt_from",
        ),
        (
            "show_wireless_profile_policy_summary/001_pages",
            "ENABLED",
            "policy_profiles/wip-b60/status",
        ),
        (
            "show_wireless_stats_ap_join_summary/001_failures",
            "  Join  ",
            "aps/706d.05ff.0859/last_failure_phase",
        ),
        (
            "show_wireless_fabric_vnid_mapping/001_subnets",
            "255.255.254.0",
            "fabric_vnid_mapping/Fabric_A_INF_VN/subnet",
        ),
    ],
)
def test_blank_cell(runtime: Muninn, case: str, cell: str, path: str) -> None:
    """Blanking one column must leave all other values under their original keys."""
    command = case.split("/")[0].replace("_", " ")
    text = _capture(case)
    expected = runtime.parse("iosxe", command, text)
    entry = expected
    *keys, field = path.split("/")
    for key in keys:
        entry = entry[key]
    del entry[field]
    assert (
        runtime.parse("iosxe", command, text.replace(cell, " " * len(cell), 1))
        == expected
    )


def test_image_status(runtime: Muninn) -> None:
    """A two-word status does not run into the version and retry time."""
    text = _capture("show_ap_image/001_images").replace("None", "In Progress", 1)
    ap = runtime.parse("iosxe", "show ap image", text)["aps"]["AP002a.106d.2e10"]
    assert ap["predownload_status"] == "In Progress"
    assert ap["predownload_version"] == "0.0.0.0"
    assert "next_retry_time" not in ap


def test_wrapped_interface(runtime: Muninn) -> None:
    """The IPv6 continuation belongs to the wrapped interface."""
    text = _capture("show_wireless_interface_summary/002_ipv6").replace(
        "GigabitEthernet0 ", "Gi1/0/1.1200\n                 "
    )
    result = runtime.parse("iosxe", "show wireless interface summary", text)
    assert result["interfaces"]["GigabitEthernet1/0/1.1200"]["ipv6_addresses"] == [
        "fd09:9:2:49::54/64"
    ]


def test_full_profile(runtime: Muninn) -> None:
    """A name can leave only one space before the description."""
    name = "a" * 33
    text = _capture("show_wireless_profile_policy_summary/001_pages").replace(
        "wip-b60".ljust(31), name + " "
    )
    profiles = runtime.parse("iosxe", "show wireless profile policy summary", text)[
        "policy_profiles"
    ]
    assert profiles[name] == {"description": "b60-voice", "status": "ENABLED"}


def test_missing_mobility_address(runtime: Muninn) -> None:
    """Keep a controller with blank public IP and PMTU."""
    text = (
        _capture("show_wireless_mobility_summary/001_local")
        .replace("N/A", "   ", 1)
        .replace("N/A                          N/A", "Down awaiting peer")
    )
    entry = runtime.parse("iosxe", "show wireless mobility summary", text)[
        "controllers"
    ]["10.10.7.177"]
    assert entry["status"] == "Down awaiting peer"
    assert "pmtu" not in entry and "public_ip" not in entry


def test_unavailable_totals(runtime: Muninn) -> None:
    """An unavailable count does not erase the neighbor address block."""
    text = (
        _capture("show_ap_cdp_neighbor/001_address_blocks")
        .replace(": 149", ": --")
        .replace("Count: 1", "Count: --", 1)
    )
    result = runtime.parse("iosxe", "show ap cdp neighbor", text)
    assert "number_of_neighbors" not in result
    ports = result["neighbors"]["0221-cap22"]["a02-21-sd-sw1.cisco.com"]
    assert ports["TenGigabitEthernet3/0/47"] == {
        "ap_ip": "10.8.33.106",
        "neighbor_ips": ["10.8.32.1"],
    }


def test_radio_placeholders(runtime: Muninn) -> None:
    """A missing power reading leaves the selection and channel intact."""
    text = _capture("show_ap_dot11_dual-band_summary/001_slots").replace(
        "23 dBm", "-- dBm"
    )
    slot = runtime.parse("iosxe", "show ap dot11 dual-band summary", text)["aps"][
        "aa-test-4800"
    ]["0"]
    assert "tx_power_dbm" not in slot and slot["tx_power_level"] == "*1/8"


def test_channel_placeholders(runtime: Muninn) -> None:
    """Omit unavailable measurements and preserve the last run state."""
    text = (
        _capture("show_ap_dot11_5ghz_channel/001_leader")
        .replace("691 seconds ago", "never")
        .replace("15 dB", "--")
        .replace("9.4.62.51", "N/A")
        .replace("-68 dBm", "-- dBm")
    )
    result = runtime.parse("iosxe", "show ap dot11 5ghz channel", text)
    assert result["last_run_seconds_ago"] == "never"
    assert "ipv4_address" not in result["channel_assignment_leader"]
    assert result["dca_sensitivity"] == {"level": "MEDIUM"}
    assert "minimum_dbm" not in result["channel_energy_levels"]


def test_partial_policy(runtime: Muninn) -> None:
    """A VLAN name, inactive timer, and omitted flow direction are independent."""
    text = (
        _capture(
            "show_wireless_profile_policy_detailed_lizzard_Fabric_F_90c67354/001_fabric"
        )
        .replace(": 1\n", ": guest\n", 1)
        .replace("36000", "never")
        .replace(" Ingress              \n", "")
    )
    result = runtime.parse("iosxe", "show wireless profile policy detailed guest", text)
    assert result["vlan"] == "guest"
    assert result["wlan_timeout"]["session_timeout"] == "never"


def test_partial_client(runtime: Muninn) -> None:
    """Keep the available timer, policy, classification and antenna fields."""
    text = (
        _capture("show_wireless_client_mac_0aba.ddff.40c9_detail/001_nearby")
        .replace("32768 sec", "--")
        .replace("priority 254", "priority --")
        .replace("-25  dBm", "N/A", 1)
        .replace("Device Type      : Android\n", "")
    )
    result = runtime.parse(
        "iosxe", "show wireless client mac 0aba.ddff.40c9 detail", text
    )
    assert result["re_authentication_timeout"] == {"seconds": 36000}
    assert result["nearby_ap_statistics"]["prateekk_cos_1"]["1"]["0"] == {
        "seconds_ago": 13
    }
    assert result["device_classification"]["device_name"] == "android-dhcp-10"
    assert (
        "priority"
        not in result["session_manager"]["local_policies"]["wlan_svc_lizzard_b1_local"]
    )


def test_inactive_session(runtime: Muninn) -> None:
    """The session may lack both a numeric duration and Apple capabilities."""
    text = (
        _capture("show_wireless_client_mac_0017.7c9a.703e_detail/001_psk")
        .replace("1800 sec (Remaining time: 795 sec)", "Timer not running")
        .split("  Apple Specific")[0]
    )
    result = runtime.parse(
        "iosxe", "show wireless client mac 0017.7c9a.703e detail", text
    )
    assert result["session_timeout"] == {"state": "Timer not running"}


def test_response_errors(runtime: Muninn) -> None:
    """A single available response error count still has list shape."""
    text = _capture("show_wireless_stats_client_detail/001_statistics")
    label = "Total association response errors"
    line = next(row for row in text.splitlines() if row.startswith(label))
    text = text.replace(line, line.replace("21", "--"), 1)
    result = runtime.parse("iosxe", "show wireless stats client detail", text)
    assert result["client_global_statistics"][label] == [21]
    with pytest.raises(ParseError, match=label):
        runtime.parse(
            "iosxe",
            "show wireless stats client detail",
            text.replace(line, line + "\n" + line),
        )


@pytest.mark.parametrize(
    ("case", "row"),
    [
        ("show_ap_status/001_modes", "not an access point"),
        ("show_wireless_cts_summary/001_modes", "unreadable profile row"),
        ("show_wireless_profile_policy_summary/001_pages", "invalid  row"),
    ],
)
def test_unaligned_text(runtime: Muninn, case: str, row: str) -> None:
    """A matching word count alone cannot identify an all-text row."""
    with pytest.raises(ParseError, match=row):
        runtime.parse(
            "iosxe", case.split("/")[0].replace("_", " "), _capture(case) + "\n" + row
        )
