"""Edge cases for IOS-XE hardware and installation reports."""

import json
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError


def _output(case: str) -> str:
    return (Path(__file__).parent / "iosxe" / case / "input.txt").read_text()


@pytest.mark.parametrize(
    ("case", "marker"),
    [
        ("show_firmware_version_all/001_components", "TAM FW"),
        ("show_install_inactive/003_processors", "IMG"),
        ("show_drops_history_qfp/001_history", "Ipv4NoAdj"),
        ("show_stack-power_budgeting/002_three_supplies", "85.0/7.9"),
        ("show_power_inline_meter/001_meters", "Gi1/0/1 "),
        ("show_power_inline_upoe-plus_module_7/001_budget", "Te7/0/1 "),
        ("show_switch_stack-ports_detail/001_links", "Data CRC"),
    ],
)
def test_invalid_and_duplicate_rows(runtime: Muninn, case: str, marker: str) -> None:
    """Report a broken or repeated row even when other rows are valid."""
    command = case.split("/")[0].replace("_", " ")
    output = _output(case)
    row = next(line for line in output.splitlines() if marker in line)
    for extra in (row, "unreadable row"):
        with pytest.raises(ParseError) as error:
            runtime.parse("iosxe", command, output.replace(row, f"{row}\n{extra}", 1))
        assert extra.strip() in str(error.value)


def test_empty_post_history(runtime: Muninn) -> None:
    """An entirely empty POST reply differs from an empty member's history."""
    output = _output("show_post/003_mixed").partition("Switch 2")[0]
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", "show post", output)
    with pytest.raises(EmptyOutputError):
        runtime.parse("iosxe", "show post", f"sw#show post\r\n{output}sw#")


def test_partial_stack_port(runtime: Muninn) -> None:
    """Keep the printed state when no link counters follow."""
    first = _output("show_switch_stack-ports_detail/001_links").splitlines()[0]
    output = first.replace("DOWN", "Administratively down")
    result = runtime.parse("iosxe", "show switch stack-ports detail", output)
    assert result["switches"]["1"]["1"] == {
        "status": "Administratively down",
        "in_loopback": "No",
    }


@pytest.mark.parametrize(
    ("case", "command"),
    [
        (
            "show_firmware_version_all/001_components",
            "show firmware version switch 1 all",
        ),
        (
            "show_firmware_version_fantray/001_fantrays",
            "show firmware version switch 1 fantray",
        ),
        ("show_install_inactive/003_processors", "show install active"),
        ("show_install_committed/001_processors", "show install uncommitted"),
    ],
)
def test_command_arguments(runtime: Muninn, case: str, command: str) -> None:
    """Command arguments do not supply or override values printed in the output."""
    output = _output(case)
    original = case.split("/")[0].replace("_", " ")
    edited = output.replace(original, command)
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", original, output
    )


@pytest.mark.parametrize(
    "case",
    [
        "show_install_summary/001_rollback",
        "show_stack-power/001_two_stacks",
        "show_stack-power_budgeting/001_basic",
        "show_power_inline_upoe-plus/001_basic",
    ],
)
def test_released_layouts(runtime: Muninn, case: str) -> None:
    """Keep the released results and tolerance for unrelated lines."""
    command = case.split("/")[0].replace("_", " ")
    output = _output(case)
    expected = json.loads(
        (Path(__file__).parent / "iosxe" / case / "expected.json").read_text()
    )
    edited = "unrelated line\n" + output.replace("auto", "AUTO")
    assert runtime.parse("iosxe", command, edited) == expected


@pytest.mark.parametrize(
    ("case", "command"),
    [
        ("show_power_inline_meter/001_meters", "show power inline meter module 1"),
        (
            "show_firmware_version_all/001_components",
            "show firmware version switch all",
        ),
        (
            "show_firmware_version_fantray/001_fantrays",
            "show firmware version switch 1 detail",
        ),
    ],
)
def test_unproven_forms(runtime: Muninn, case: str, command: str) -> None:
    """Reject unsupported selectors and incomplete member selection."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command, f"sw#{command}\n{_output(case)}")


def test_post_phase_and_echo(runtime: Muninn) -> None:
    """Accept the abbreviated echo and keep unfamiliar event phases."""
    output = _output("show_post/003_mixed")
    result = runtime.parse(
        "iosxe", "show post", "sw#sh post\n" + output.replace("Begin", "Paused")
    )
    assert result["switches"]["2"][0]["phase"] == "Paused"


def test_firmware_columns(runtime: Muninn) -> None:
    """Keep the bundled version in place and reject a bogus component parent."""
    output = _output("show_firmware_version_fantray/001_fantrays")
    edited = output.replace("25010624", " " * 8, 1)
    slots = runtime.parse("iosxe", "show firmware version fantray", edited)["slots"]
    assert slots["FT1"]["Fantray"] == {"bundled": "25010624", "mismatch": "No"}
    long = output.replace("Fantray                       ", "X" * 35 + " ")
    assert (
        "X" * 35
        in runtime.parse("iosxe", "show firmware version fantray", long)["slots"]["FT1"]
    )
    output = _output("show_firmware_version_all/001_components")
    with pytest.raises(ParseError, match="bad parent"):
        runtime.parse(
            "iosxe",
            "show firmware version all",
            output.replace(" 6    Supervisor (Active)", "bad parent"),
        )


def test_wrapped_alarm_ports(runtime: Muninn) -> None:
    """Join a wrapped source and a wrapped list of profile interfaces."""
    output = _output("show_facility-alarm_relay_major/001_link_fault")
    edited = output.replace("1/8      ", "1/8\n" + " " * 24)
    command = "show facility-alarm relay major"
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, output
    )
    output = _output("show_alarm_profile/001_profiles")
    edited = output.replace("1/7 ", "1/7\n                      ")
    command = "show alarm profile"
    assert runtime.parse("iosxe", command, edited) == runtime.parse(
        "iosxe", command, output
    )


def test_sparse_power_rows(runtime: Muninn) -> None:
    """Blank columns must not change the meaning of later fields."""
    output = _output("show_env_rps/001_absent").replace("<>", "<>" + " " * 29 + "3")
    assert (
        runtime.parse("iosxe", "show env rps", output)["switches"]["1"]["rps_port"]
        == "3"
    )
    output = _output("show_power_inline_upoe-plus_module_7/001_budget")
    edited = output.replace("5,5     Ieee", "        Ieee").replace(
        "Te7/0/1     ", "TenGigabitEthernet7/0/1\n            "
    )
    result = runtime.parse("iosxe", "show power inline upoe-plus module 7", edited)
    port = result["interfaces"]["TenGigabitEthernet7/0/1"]
    assert port["device"] == "Ieee PD" and "class_" not in port
    output = _output("show_stack-power_budgeting/002_three_supplies")
    edited = output.replace("500    1700", "       1700")
    result = runtime.parse("iosxe", "show stack-power budgeting", edited)
    switch = result["power_stacks"]["Powerstack-Ring"]["switches"]["1"]
    assert "power_supply_c_w" not in switch and switch["power_budget_w"] == 1700


def test_partial_meter_and_lldp(runtime: Muninn) -> None:
    """Keep a meter without buckets and one-sided LLDP readings."""
    output = _output("show_power_inline_meter/001_meters")
    edited = output.replace("0   0-0-0-0-0-0-0-0-0-0-0-0", "--", 1)
    meters = runtime.parse("iosxe", "show power inline meter", edited)["interfaces"]
    assert meters["GigabitEthernet1/0/1"] == {
        "meter_update_time": "2024-03-06 16:43:37 UTC"
    }
    output = _output("show_power_inline_Te7_0_37_detail/001_lldp")
    edited = output.replace("Type 2 PSE", " " * 10).replace(
        "Primary              PSE", "Primary"
    )
    result = runtime.parse("iosxe", "show power inline Te7/0/37 detail", edited)
    lldp = result["interfaces"]["TenGigabitEthernet7/0/37"]["lldp_power_negotiation"]
    assert "power_type" not in lldp["sent_to_pd"]
    assert lldp["received_from_pd"]["power_type"] == "Type 2 PD"
    assert "power_source" not in lldp["received_from_pd"]
    with pytest.raises(ParseError, match="Admin Value"):
        runtime.parse(
            "iosxe",
            "show power inline Te7/0/37 detail",
            output.replace("Admin Value:", "Admin Value: --\nAdmin Value:"),
        )
    for port, case, old, field in (
        (
            "Tw1/0/25",
            "001_shutdown",
            "32 seconds",
            "lldp_port_shutdown_time_requested_seconds",
        ),
        ("Te1/0/37", "001_meter", "0.0 ", "metered_energy_value_watt_seconds"),
    ):
        output = _output(f"show_power_inline_{port.replace('/', '_')}_detail/{case}")
        edited = output.replace(old, "--")
        result = runtime.parse("iosxe", f"show power inline {port} detail", edited)
        assert field not in next(iter(result["interfaces"].values()))


def test_partial_smartpower(runtime: Muninn) -> None:
    """A wrapped port can lack its final type and the usage reading."""
    output = _output("show_smartpower_children/001_children").split("Subtotals:")[0]
    edited = (
        output.replace("Tw1/0/1     ", "Tw1/0/1\n            ")
        .replace("7.3", "N/A")
        .replace("    PoE", "")
    )
    result = runtime.parse("iosxe", "show smartpower children", edited)
    child = result["children"]["SEP10BD18DD4A19"]
    assert child["interface"] == "TwoGigabitEthernet1/0/1"
    assert "type" not in child and "usage_w" not in child and "subtotals" not in result


@pytest.mark.parametrize(
    ("case", "old", "new", "path"),
    [
        (
            "show_issu_clients/001_clients",
            "Entity_Count = 1",
            "Entity_Count = --",
            "clients.2.entity_count",
        ),
        (
            "show_drops_history_qfp/001_history",
            "199674",
            "-",
            "global_drop_stats.Ipv4NoAdj.all",
        ),
        ("show_qfp_drops_thresholds/001_thresholds", "30", "n/a", "thresholds.19"),
        (
            "show_env_temperature_status/001_thresholds",
            "Yellow Threshold : 65 Degree Celsius",
            "",
            "yellow_threshold_c",
        ),
        (
            "show_switch_stack-ports_detail/001_links",
            "Data CRC 0",
            "Data CRC --",
            "switches.1.1.crc_errors.data_crc",
        ),
        (
            "show_install_rollback_id_2/001_image",
            "Reload required: NO",
            "",
            "reload_required",
        ),
    ],
)
def test_unreported_values(
    runtime: Muninn, case: str, old: str, new: str, path: str
) -> None:
    """Drop a missing reading without losing the surrounding entry."""
    output = _output(case).replace(old, new, 1)
    entry = runtime.parse("iosxe", case.split("/")[0].replace("_", " "), output)
    *parents, key = path.split(".")
    for parent in parents:
        entry = entry[parent]
    assert key not in entry


def test_partial_install_reports(runtime: Muninn) -> None:
    """Handle a version without packages and package metadata without SMU details."""
    output = _output("show_install_version_all/001_versions").split("Package List:")[0]
    versions = runtime.parse("iosxe", "show install version all", output)
    assert "packages" not in versions["locations"]["R0"]["17.03.04.0.5557"]
    output = _output("show_install_package_wlc/001_package")
    command = output.splitlines()[0].split("#")[1]
    edited = output[: output.index("SMU ID:")] + output[output.index("Package:") :]
    edited = (
        edited.replace("657171504", "--")
        .replace("none", "x86")
        .replace("not bootable", "bootable")
    )
    package = runtime.parse("iosxe", command, edited)
    assert "smu_id" not in package and "size" not in package["package_file"]
    assert package["package_file"]["bootable"] is True
    assert (
        package["package_file"]["internal_package_information"]["boot_architecture"]
        == "x86"
    )
