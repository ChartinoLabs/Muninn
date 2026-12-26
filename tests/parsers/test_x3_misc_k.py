"""Exercise IOS-XE partial reports, duplicate identifiers, and invalid data rows."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError


def _capture(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "prefix"),
    [
        ("show_umbrella_config/002_dnscrypt", "Token:"),
        ("show_utd_engine_standard_config/001_unified_policy", "Unified Policy:"),
        ("show_utd_engine_standard_statistics_url/001_url_filter", "Blacklist Hit"),
        ("show_utd_engine_standard_status/001_cloud", "Engine(#1)"),
        ("show_voice_dsp_group_all/001_slots", "Device idx:"),
        ("show_umbrella_deviceid/001_registered", "GigabitEthernet"),
        ("show_utd_engine_standard_statistics/001_two_engines", "GRE IP6 Ext:"),
        ("show_vmi_neighbors_detail/001_metrics", "PADG xmit: seq_num"),
        ("show_voice_call_summary/001_idle", "1/0/0:23.1"),
        ("show_voice_dsp/001_signaling", "DM8147"),
        ("show_voice_dsp_a/001_active", "SP2700"),
        ("show_xfsu_eligibility/002_stack", "Network Advantage License"),
        ("show_xfsu_status/001_clients", "Client OSPFV3"),
    ],
)
def test_bad_table_rows(runtime: Muninn, case: str, prefix: str) -> None:
    """An invalid row or repeated key must identify the offending row."""
    output = _capture(case)
    command = case.split("/")[0].replace("_", " ")
    row = next(line for line in output.splitlines() if line.strip().startswith(prefix))
    for extra in (row, "unreadable row"):
        with pytest.raises(ParseError) as exc:
            runtime.parse("iosxe", command, output.replace(row, row + "\n" + extra, 1))
        assert extra.strip() in str(exc.value)


def test_engine_down(runtime: Muninn) -> None:
    """Accept a multiword reason and an absent update section."""
    output = _capture("show_utd_engine_standard_status/001_cloud")
    output = output.partition("Signature update status:")[0]
    output = output.replace("Yes Green None", "No Degraded Waiting for resources", 1)
    result = runtime.parse("iosxe", "show utd engine standard status", output)
    assert "signature_update_status" not in result
    assert result["engines"]["1"] == {
        "running": "No",
        "health": "Degraded",
        "reason": "Waiting for resources",
    }


@pytest.mark.parametrize("pair", ["- 7", "  7"])
def test_missing_first_counter(runtime: Muninn, pair: str) -> None:
    """An unavailable reading must not shift the next column."""
    output = _capture("show_utd_engine_standard_statistics_url/001_url_filter")
    result = runtime.parse(
        "iosxe", "show utd engine standard statistics url", output.replace("0 0", pair)
    )
    assert result["urlf_statistics"]["Blacklist Hit Count"] == {"second_column": 7}


def test_vmi_timer_indexes(runtime: Muninn) -> None:
    """Keep each timer's printed index and reject a repeated index."""
    output = _capture("show_vmi_neighbors_detail/001_metrics")
    command = "show vmi neighbors detail"
    missing = output.replace("[1]-2000", "[1]-not set")
    vmi = runtime.parse("iosxe", command, missing)["interfaces"]["vmi1"]
    neighbor = vmi["neighbors"]["FE80::21E:7AFF:FEC6:7900"]
    timers = neighbor["pppoe_flow_control_stats"]["padg_timers_ms"]
    assert timers == {"0": 1000, "2": 3000, "3": 4000, "4": 5000}
    with pytest.raises(ParseError, match="PADG Timers"):
        runtime.parse("iosxe", command, missing.replace("[2]-3000", "[1]-3000"))


def test_switch_inventory(runtime: Muninn) -> None:
    """Route a different switch and processor through the mode parser."""
    output = _capture("show_version_switch_1_r0_running/001_consolidated")
    command = "show version switch 3 R1 installed"
    assert runtime.parse("iosxe", command, output) == runtime.parse(
        "iosxe", "show version installed", output
    )
    with pytest.raises(ParseError, match="Package: bad line"):
        runtime.parse("iosxe", command, output + "\nPackage: bad line")


def test_released_inventory(runtime: Muninn) -> None:
    """Preserve the label filtering and reported values of show version installed."""
    output = _capture("show_version_installed/001_packages")
    output = output.replace("version: n/a", "version: Unknown", 1)
    result = runtime.parse("iosxe", "show version installed", "Inventory\n" + output)
    assert result["packages"]["RP0"]["provisioning file"]["version"] == "Unknown"


def test_partial_package(runtime: Muninn) -> None:
    """Missing build data must not consume the next package."""
    output = _capture("show_version_rp_active_running/001_active")
    output = output.replace("  Built: n/a, by: n/a", "")
    result = runtime.parse("iosxe", "show version RP active running", output)
    assert "file_sha1_checksum" in result["packages"]["RP0"]["Provisioning File"]
    assert result["packages"]["RP0"]["rpbase"]["built_by"] == "mcpre"


def test_invalid_rp(runtime: Muninn) -> None:
    """An unrelated processor selector must not route to the RP inventory."""
    output = _capture("show_version_rp_active_running/001_active")
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", "show version RP switch running", output)


def test_standby_offline(runtime: Muninn) -> None:
    """A report header alone does not turn an offline reply into inventory."""
    output = _capture("show_version_rp_standby_running/001_standby")
    reply = "The standby Route-Processor is currently offline"
    with pytest.raises(EmptyOutputError):
        runtime.parse(
            "iosxe",
            "show version RP standby running",
            output.partition("Package:")[0] + reply,
        )


def test_invalid_resolver(runtime: Muninn) -> None:
    """A list number alone cannot make arbitrary text a resolver address."""
    output = _capture("show_umbrella_config/001_no_interfaces")
    with pytest.raises(ParseError, match="1. unreadable"):
        runtime.parse(
            "iosxe",
            "show umbrella config",
            output.replace("208.67.220.220", "unreadable"),
        )


def test_umbrella_vrfs(runtime: Muninn) -> None:
    """Separate repeated interfaces by VRF, even without counts or parameter maps."""
    output = _capture("show_umbrella_config/002_dnscrypt").split("Configured Umbrella")[
        0
    ]
    output = output.replace('out" config: 1', 'out" config: -')
    output = output.replace(
        "global(Id: 0)", "global (Id: 0)\n2. Gi2/0/1\nVRF: red(Id: -)", 1
    )
    result = runtime.parse("iosxe", "show umbrella config", output)
    assert "configured_parameter_maps" not in result
    direction = result["interface_config"]["out"]
    assert "number_of_interfaces" not in direction
    assert direction["vrfs"]["global"]["vrf_id"] == "0"
    assert direction["vrfs"]["red"] == {"interfaces": {"GigabitEthernet2/0/1": {}}}


@pytest.mark.parametrize("blank", ["9200_9300_tag", "200 SUCCESS", "010abd2ec0dcffe3"])
def test_registration_blanks(runtime: Muninn, blank: str) -> None:
    """A missing field cannot absorb words from the status."""
    output = _capture("show_umbrella_deviceid/001_registered")
    output = output.replace(blank, " " * len(blank))
    entry = runtime.parse("iosxe", "show umbrella deviceid", output)["interfaces"]
    fields = {
        "tag": "9200_9300_tag",
        "status": "200 SUCCESS",
        "device_id": "010abd2ec0dcffe3",
    }
    assert entry["GigabitEthernet2/0/7"] == {
        k: v for k, v in fields.items() if v != blank
    }


@pytest.mark.parametrize(
    ("name", "gap"),
    [
        ("FortyGigabitEthernet2/0/7", "\n" + " " * 24),
        ("TenGigabitEthernet10/0/7", ""),
    ],
)
def test_long_registration(runtime: Muninn, name: str, gap: str) -> None:
    """Read interfaces that wrap or fill their column."""
    output = _capture("show_umbrella_deviceid/002_queued")
    output = output.replace("GigabitEthernet2/0/7    ", name + gap)
    result = runtime.parse("iosxe", "show umbrella deviceid", output)
    assert result["interfaces"][name]["status"] == "REQ QUEUED"


def test_blank_engine_columns(runtime: Muninn) -> None:
    """A reason can appear without health information."""
    output = _capture("show_utd_engine_standard_status/001_cloud")
    output = output.replace("Yes Green None", "No        Waiting for resources", 1)
    output = output.replace("Yes Green None", "    Green No signature")
    result = runtime.parse("iosxe", "show utd engine standard status", output)
    assert result["engines"]["2"] == {"health": "Green", "reason": "No signature"}
    assert result["engines"]["1"] == {
        "running": "No",
        "reason": "Waiting for resources",
    }


def test_missing_percentage(runtime: Muninn) -> None:
    """A placeholder may replace the entire percentage."""
    output = _capture("show_utd_engine_standard_statistics/001_two_engines")
    output = output.replace("0 (  0.000%)", "6 (  N/A)", 1)
    result = runtime.parse("iosxe", "show utd engine standard statistics", output)
    assert result["engines"]["1"]["packet_io_totals"]["Analyzed"] == {"count": 6}


def test_vmi_missing_numbers(runtime: Muninn) -> None:
    """A missing count or measurement must not omit the neighbor or other readings."""
    output = _capture("show_vmi_neighbors_detail/001_metrics")
    output = output.replace("1 vmi1", "- vmi1").replace("Max=100%", "Max=--")
    result = runtime.parse("iosxe", "show vmi neighbors detail", output)
    vmi = result["interfaces"]["vmi1"]
    assert "neighbor_count" not in vmi
    neighbor = vmi["neighbors"]["FE80::21E:7AFF:FEC6:7900"]
    assert neighbor["metric_data"]["resource_percent"] == {"min": 100, "avg": 100}


def test_voice_call_columns(runtime: Muninn) -> None:
    """Leave the VTSP column blank and retain the VPM state."""
    output = _capture("show_voice_call_summary/001_idle")
    row = output.splitlines()[2]
    output = output.replace(row, row[:-1].ljust(51) + "S_IDLE")
    output = output.replace("-  -\n", "-   S_CONNECTED_LONGWORD S_ACTIVE\n", 1)
    result = runtime.parse("iosxe", "show voice call summary", output)
    assert result["ports"]["1/0/0:23.2"]["vpm_state"] == "S_ACTIVE"
    assert result["ports"]["1/0/0:23.1"] == {
        "port": "1/0/0:23.1",
        "vpm_state": "S_IDLE",
    }


@pytest.mark.parametrize(
    ("case", "table", "packets", "port"),
    [
        ("show_voice_dsp/001_signaling", "signaling_channels", "5/0", "1/0/0"),
        ("show_voice_dsp_a/001_active", "active_voice_channels", "738/845", "1/0/2"),
    ],
)
def test_sparse_dsp(
    runtime: Muninn, case: str, table: str, packets: str, port: str
) -> None:
    """Keep the channel and TX value when a voice port or RX count is missing."""
    output = _capture(case).replace(port, " " * len(port))
    command = case.split("/")[0].replace("_", " ")
    for value in ("1/N/A", ""):
        result = runtime.parse("iosxe", command, output.replace(packets, value, 1))
        channel = result["flex_voice_cards"]["1/0"][table]["001"]["01"]
        assert "voice_port" not in channel and "rx_packets" not in channel
        assert channel.get("tx_packets") == (1 if value else None)


def test_missing_signaling_table(runtime: Muninn) -> None:
    """Distinguish an absent table from an explicitly empty one."""
    output = _capture("show_voice_dsp/001_signaling")
    start = output.index("*DSP SIGNALING")
    output = output[:start] + output[output.index("---", start) :]
    result = runtime.parse("iosxe", "show voice dsp", output)
    assert result["flex_voice_cards"]["0/1"] == {"voice_channels": {}}


def test_offline_dsp(runtime: Muninn) -> None:
    """An offline DSP may omit its firmware and slot ID."""
    output = _capture("show_voice_dsp_group_all/001_slots").replace(
        "slot id 1", "slot id -"
    )
    output = output.replace("UP, firmware: 60.1.4", "Offline", 1)
    slot = runtime.parse("iosxe", "show voice dsp group all", output)["slots"]["0/1"]
    assert "slot_id" not in slot
    assert slot["dsps"]["1"]["state"] == "Offline"


def test_full_check_name(runtime: Muninn) -> None:
    """The label can fill its column up to the first status character."""
    output = _capture("show_xfsu_eligibility/002_stack")
    output = output.replace(
        "Network Advantage License Yes", "Network Advantage LicensesYes"
    )
    checks = runtime.parse("iosxe", "show xfsu eligibility", output)[
        "eligibility_checks"
    ]
    assert checks["Network Advantage Licenses"] == {"status": "Yes"}


def test_blank_client_status(runtime: Muninn) -> None:
    """Preserve the client ID without a final status."""
    output = _capture("show_xfsu_status/001_clients").replace("none: Up", "none:", 1)
    clients = runtime.parse("iosxe", "show xfsu status", output)["clients"]
    assert clients["OSPFV3"] == {"client_id": "0x10203004"}
