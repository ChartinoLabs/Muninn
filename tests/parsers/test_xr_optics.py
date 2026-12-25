"""IOS-XR optical controller and synchronization edge cases."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = Path(__file__).parent / "cisco_iosxr" / command
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("directory", "before", "after"),
    [
        ("show_controllers_optics_all", "Optics0/2/0/1\n", "Optics0/2/0/0\n"),
        ("show_controllers_optics_all_db", "Controller State: Up", "bad state row"),
        ("show_controllers_optics_all", "Optics not present", "bad optics row"),
        ("show_controllers_optics_all_db", "Port:    Optics0/2/0/0", "bad port"),
        ("show_controllers_optics_0_0_0_16_breakout-details", "10G", "bad"),
        ("show_ptp_foreign-masters_gigabitethernet0_0_0_2", "Class: 6", "Class: bad"),
        ("show_controllers_optics_all_appsel_advertised", "2       |", "1       |"),
        ("show_controllers_optics_all_appsel_detailed", "2       |", "bad row"),
        ("show_controllers_optics_0_0_0_2_fec-thresholds", "1.9500E-02", "bad"),
        ("show_controllers_optics_all_dwdm-carrier-map", "196.05", "bad"),
        ("show_controllers_optics_0_0_0_8_prbs-info", "23.11", "bad"),
        ("show_controllers_coherentdsp_0_0_0_0", "LOS-P = 0", "bad alarm"),
        ("show_ptp_platform_servo", "T4:", "bad sample"),
        ("show_frequency_synchronization_interfaces_brief", "100", "bad"),
    ],
)
def test_bad_row(runtime: Muninn, directory: str, before: str, after: str) -> None:
    """Malformed rows and duplicate keys include the offending text."""
    path = Path(__file__).parent / "cisco_iosxr" / directory / "command.txt"
    command = path.read_text().strip() if path.exists() else directory.replace("_", " ")
    raw = _capture(directory)
    assert before in raw
    with pytest.raises(ParseError) as error:
        runtime.parse("ios-xr", command, raw.replace(before, after, 1))
    assert after.strip() in str(error.value)


def test_partial_controller(runtime: Muninn) -> None:
    """A new state can appear without an administrative state."""
    raw = _capture("show_controllers_optics_0_0_0_16_2_db")
    raw = raw.replace("In Service", "N/A").replace("Down", "Initializing")
    result = runtime.parse("ios-xr", "show controllers optics 0/0/0/16/2 db", raw)
    assert result == {"controller_state": "Initializing"}


def test_wildcard_thresholds(runtime: Muninn) -> None:
    """Keep both copies of the same FEC parameter on different ports."""
    raw = _capture("show_controllers_optics_0_0_0_2_fec-thresholds")
    table = raw[raw.index("FEC Threshold Information") :]
    output = f"Port: Optics0/2/0/0\n{table}\nPort: Optics0/2/0/1\n{table}"
    result = runtime.parse("ios-xr", "show controllers optics * fec-thresholds", output)
    assert set(result["ports"]) == {"Optics0/2/0/0", "Optics0/2/0/1"}


@pytest.mark.parametrize(
    "suffix", ["appsel advertised", "appsel detailed", "prbs-info"]
)
def test_unavailable(runtime: Muninn, suffix: str) -> None:
    """Only the complete unavailable reply is empty."""
    reply = (
        "PRBS information is not available on the port"
        if suffix == "prbs-info"
        else "Application code information is not available on the optics"
    )
    command = f"show controllers optics 0/0/0/2 {suffix}"
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, reply)
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, f"xr# {command}\r\n{reply}\r\nxr#")
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", command, reply + "\nunreadable row")


def test_released_diagnostics(runtime: Muninn) -> None:
    """Keep unfamiliar single-port lines harmless and accept leading decimals."""
    raw = _capture("show_controllers_optics_0_0_1_2")
    raw = raw.replace(
        "Optics Status", "Optics Status\nFuture status: Idle\nMode = Auto"
    )
    raw = raw.replace("191.30THz", "--THz")
    raw = raw.replace("0.99 dBm", ".99 dBm").replace("98 %", "-- %")
    result = runtime.parse("ios-xr", "show controllers optics 0/0/1/2", raw)
    assert result["measurements"]["actual_tx_power_dbm"] == 0.99
    assert "frequency_thz" not in result["measurements"]
    assert "lbc_high_threshold_percent" not in result["measurements"]


def test_blank_lane_frequency(runtime: Muninn) -> None:
    """An empty last column leaves the RX power on its lane."""
    raw = _capture("show_controllers_optics_all").replace("dBm       N/A", "dBm")
    raw = raw.replace("0.0 mA", "-- mA").replace("-40.00 dBm", "N/A dBm", 1)
    result = runtime.parse("ios-xr", "show controllers optics *", raw)
    assert result["ports"]["Optics0/2/0/4"]["lanes"]["0"] == {"rx_power_dbm": -40}


@pytest.mark.parametrize(
    "suffix",
    [
        "0_0_0_16_breakout-details",
        "0_0_0_16_2_db",
        "0_0_0_16_dwdm-carrier-map",
        "0_0_0_2_fec-thresholds",
        "0_0_0_8_appsel_detailed",
        "0_0_0_0_appsel_advertised",
        "all_appsel_detailed",
        "all_appsel_advertised",
    ],
)
def test_captured_alias(runtime: Muninn, suffix: str) -> None:
    """The echoed spelling and the documented command use the same parser."""
    directory = "show_controllers_optics_" + suffix
    raw = _capture(directory)
    command = (
        (Path(__file__).parent / "cisco_iosxr" / directory / "command.txt")
        .read_text()
        .strip()
    )
    alias = raw.splitlines()[0].split("#")[-1]
    echoed = "RP/0/RP0/CPU0:xr# " + raw.split("#")[-1]
    assert runtime.parse("ios-xr", alias, echoed) == runtime.parse(
        "ios-xr", command, raw
    )


def test_advertised_partial_code(runtime: Muninn) -> None:
    """The description can survive a missing ID."""
    raw = _capture("show_controllers_optics_all_appsel_advertised").replace(
        "29    ETH", "--    ETH", 1
    )
    result = runtime.parse("ios-xr", "show controllers optics * appsel advertised", raw)
    app = result["ports"]["Optics0/0/0/1"]["applications"]["1"]
    assert "host_id" not in app and app["host_description"].startswith("ETH 400G")


def test_breakout_placeholders(runtime: Muninn) -> None:
    """An unavailable speed or omitted count leaves the physical channel count."""
    raw = _capture("show_controllers_optics_0_0_0_16_breakout-details")
    raw = "\n".join(line for line in raw.splitlines() if "Breakouts" not in line)
    result = runtime.parse(
        "ios-xr",
        "show controllers optics 0/0/0/16 breakout-details",
        raw.replace("10G", "--"),
    )
    assert result == {
        "optics_port": "Optics0_0_0_16",
        "physical_channels_per_interface": 1,
    }


def test_blank_threshold_and_carrier(runtime: Muninn) -> None:
    """Keep the clear threshold and wavelength in their printed columns."""
    raw = _capture("show_controllers_optics_0_0_0_2_fec-thresholds")
    result = runtime.parse(
        "ios-xr",
        "show controllers optics 0/0/0/2 fec-thresholds",
        raw.replace("2.0500E-02", " " * 10),
    )
    assert result["media_fec_excess_degrade"] == {"clear_threshold": 0.0202}
    raw = _capture("show_controllers_optics_0_0_0_16_dwdm-carrier-map")
    raw = raw.replace("DWDM Carrier Band:: OPTICS_C_BAND", "")
    result = runtime.parse(
        "ios-xr",
        "show controllers optics 0/0/0/16 dwdm-carrier-map",
        raw.replace("193.70", " " * 6),
    )
    assert result["channels"]["49"] == {
        "g_694_1_channel_number": 12,
        "wavelength_nm": 1547.715,
    }


def test_prbs_partial_lane(runtime: Muninn) -> None:
    """A timestamp must not supply the missing lock time."""
    raw = _capture("show_controllers_optics_0_0_0_46_prbs-info")
    raw = raw.replace("-            22 Sep", "             22 Sep").replace(
        "44 seconds", "- seconds"
    )
    result = runtime.parse("ios-xr", "show controllers optics 0/0/0/46 prbs-info", raw)
    assert result["configured_time"] == {"timestamp": "22 Sep 17:08:25"}
    lane = result["lanes"]["0"]
    assert "lock_time_seconds" not in lane
    assert lane["lock_lost_timestamp"] == "22 Sep 17:08:38"


def test_synchronization_columns(runtime: Muninn) -> None:
    """Read a wrapped name, blank sent QL, and absent source independently."""
    raw = _capture("show_frequency_synchronization_interfaces_brief")
    raw = raw.replace(
        ">S   TenGigE0/0/0/1/0         ",
        "D    HundredGigE0/0/0/10/100.3000\n" + " " * 30,
    )
    raw = raw.replace("100 PRC", "100    ", 1).replace(
        "PRC   Internal0 [0/RP0/CPU0]", "PRC"
    )
    result = runtime.parse(
        "ios-xr", "show frequency synchronization interfaces brief", raw
    )
    down, up = result["interfaces"].values()
    assert down["flags"] == "D" and down["output_driven_by"] == "Internal0"
    assert "sent_ql" not in down and "output_driven_by" not in up


def test_foreign_clock_placeholders(runtime: Muninn) -> None:
    """A partially populated clock and grant keep the other values."""
    raw = _capture("show_ptp_foreign-masters_gigabitethernet0_0_0_2")
    raw = (
        raw.replace("Unicast", "N/A")
        .replace("Priority1: 128", "Priority1: -")
        .replace("300 seconds", "N/A seconds")
    )
    name = "GigabitEthernet0/0/0/2"
    result = runtime.parse("ios-xr", f"show ptp foreign-masters {name}", raw)
    clock = result["interfaces"][name]["masters"]["192.168.254.1"]
    assert "mode" not in clock
    assert clock["sync_granted"] == {"messages_per_second": 64}
    assert "priority1" not in clock["received_clock_properties"]
    assert clock["received_clock_properties"]["priority2"] == 128


def test_servo_placeholders(runtime: Muninn) -> None:
    """Keep signed seconds and available samples and adjustments."""
    raw = _capture("show_ptp_platform_servo").replace("Running", "Unknown")
    raw = raw.replace("1674494194.372885045", "--").replace("16 nsecs", "- nsecs")
    result = runtime.parse(
        "ios-xr", "show ptp platform servo", raw.replace("1497", "N/A")
    )
    assert "servo_status" not in result and "step_time" not in result
    assert "t2" not in result["previous_received_timestamp"]
    assert result["offset_from_master"] == {"seconds": "-0"}
    assert result["adjust_freq"] == 4891


def test_location_without_source(runtime: Muninn) -> None:
    """The location still belongs in brackets if the source is blank."""
    raw = _capture("show_frequency_synchronization_interfaces_brief")
    command = "show frequency synchronization interfaces brief"
    result = runtime.parse("ios-xr", command, raw.replace("Internal0", " " * 9))
    entry = next(iter(result["interfaces"].values()))
    assert entry["source_location"] == "0/RP0/CPU0" and "output_driven_by" not in entry


def test_ptp_pipe(runtime: Muninn) -> None:
    """The interface argument ends before a pipe."""
    raw = _capture("show_ptp_foreign-masters_gigabitethernet0_0_0_2")
    with pytest.raises(ParserNotFoundError):
        runtime.parse("ios-xr", "show ptp foreign-masters Gi0/0/0/2|include", raw)
