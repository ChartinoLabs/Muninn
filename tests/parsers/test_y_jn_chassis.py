"""Edge cases for Junos chassis and version output."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

_JUNOS = Path(__file__).parent / "juniper_junos"


def _capture(command: str) -> str:
    directory = _JUNOS / command.replace(" ", "_")
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    ("command", "fragment"),
    [
        ("show chassis fpc", "Testing"),
        ("show chassis fpc detail", "Total CPU DRAM"),
        ("show chassis environment", "2760 RPM"),
        ("show chassis fpc pic-status", "PIC 0"),
        ("show chassis fabric summary", "Spare"),
        ("show chassis alarms", "Major"),
        ("show version invoke-on all-routing-engines", "OS Kernel"),
        ("show chassis environment fpc", "1214 mV"),
        ("show chassis environment psm", "560.00"),
        ("show chassis fabric plane", "PFE 0"),
        ("show chassis hardware extensive", "Address 0x10"),
        ("show chassis power", "489.25"),
        ("show chassis routing-engine", "42 degrees"),
        ("show chassis pic fpc-slot 0 pic-slot 0", "1310 nm"),
        ("show version detail", "MGD release"),
    ],
)
def test_bad_row(runtime: Muninn, command: str, fragment: str) -> None:
    """An invalid row must be identified even among valid rows."""
    raw = _capture(command)
    row = next(line for line in raw.splitlines() if fragment in line)
    bad = row[: len(row) - len(row.lstrip())] + "unreadable"
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("juniper_junos", command, raw.replace(row, bad, 1))


def test_slot_state_and_duplicate(runtime: Muninn) -> None:
    """An offline slot may have no readings, and must not replace another slot."""
    command = "show chassis fpc"
    raw = _capture(command).replace("1  Empty", "1  Offline", 1)
    data = runtime.parse("juniper_junos", command, "{primary:node0}\n" + raw)
    assert data["slots"]["1"] == {"state": "Offline"}
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("juniper_junos", command, raw.replace("1  Offline", "0  Offline"))


def test_multiple_engines(runtime: Muninn) -> None:
    """A second engine keeps its own hostname and package list."""
    command = "show version invoke-on all-routing-engines"
    raw = _capture(command)
    second = (
        raw[raw.index("re0:") :]
        .replace("re0:", "re1:")
        .replace("sr_hktGDS201", "backup")
    )
    engines = runtime.parse("juniper_junos", command, raw + second)["routing_engines"]
    assert engines["re1"]["hostname"] == "backup"
    assert engines["re0"]["software_packages"] == engines["re1"]["software_packages"]


@pytest.mark.parametrize(
    "command", ["show chassis hardware extensive", "show version detail"]
)
def test_no_forwarding(runtime: Muninn, command: str) -> None:
    """Both command forms use the same parser and retain the same fields."""
    raw = _capture(command)
    alias = command + " no-forwarding"
    expected = runtime.parse("juniper_junos", command, raw)
    assert (
        runtime.parse("juniper_junos", alias, raw.replace(command, alias)) == expected
    )


def test_placeholder_keeps_other_readings(runtime: Muninn) -> None:
    """A placeholder for available memory leaves the installed value intact."""
    command = "show chassis routing-engine"
    raw = _capture(command).replace("32733 MB", "N/A MB", 1)
    entry = runtime.parse("juniper_junos", command, raw)["slots"]["0"]
    assert "dram_mb" not in entry
    assert entry["installed_dram_mb"] == 32768
    raw = raw.replace("0.26", "    ", 1)
    entry = runtime.parse("juniper_junos", command, raw)["slots"]["0"]
    assert "load_average_5min" not in entry
    assert entry["load_average_15min"] == 0.23


def test_junos_prompts(runtime: Muninn) -> None:
    """Prompt text and CRLFs preserve the reply, including the empty case."""
    command = "show chassis alarms"
    echo = f"{{primary:node0}}\r\nuser@mx> {command}\r\n"
    prompt = "\r\n{master}\r\nuser@mx>"
    raw = _capture(command)
    wrapped = echo + raw.replace("\n", "\r\n") + prompt
    assert runtime.parse("juniper_junos", command, wrapped) == runtime.parse(
        "juniper_junos", command, raw
    )
    sparse = runtime.parse(
        "juniper_junos", command, raw.replace("2 alarms", "-- alarms")
    )
    assert "active_alarms" not in sparse and len(sparse["alarms"]) == 2
    with pytest.raises(EmptyOutputError):
        runtime.parse(
            "juniper_junos", command, echo + "No alarms currently active" + prompt
        )


def test_released_firmware(runtime: Muninn) -> None:
    """Keep the released handling of skipped lines and repeated versions."""
    command = "show chassis firmware"
    raw = _capture(command)
    expected = runtime.parse("juniper_junos", command, raw)
    assert runtime.parse("juniper_junos", command, raw + "\nnotice\n" + raw) == expected


def test_released_inventory(runtime: Muninn) -> None:
    """Plain inventory accepts name-only items and skips rows without a name."""
    command = "show chassis hardware"
    raw = _capture(command).rstrip() + "\nMidplane 1\n" + " " * 39 + "continued"
    assert runtime.parse("juniper_junos", command, raw)["Midplane 1"] == {}


def test_inventory_columns(runtime: Muninn) -> None:
    """A full serial, a colon in a description, and sparse disk fields stay separate."""
    command = "show chassis hardware detail"
    serial = "123456789012345678"
    raw = _capture(command).replace("ABAC9716          Lower", serial + "Lower:")
    raw = raw.replace("3919 MB", "N/A MB").replace(" Disk 1", "")
    data = runtime.parse("juniper_junos", command, raw)
    assert data["Midplane"]["serial_number"] == serial
    assert data["Midplane"]["description"] == "Lower: Backplane"
    disks = data["Routing Engine 0"]["children"]
    assert "capacity_mb" not in disks["ad0"]
    assert disks["ad1"]["serial_number"] == "P1T12003591504100303"
    assert "description" not in disks["ad1"]


def test_vmx_without_disk(runtime: Muninn) -> None:
    """The CPU can still identify the detail layout when the disk is absent."""
    command = "show chassis hardware detail no-forwarding"
    lines = _capture(command).splitlines()
    raw = "\n".join(line for line in lines if "cd0" not in line)
    data = runtime.parse("juniper_junos", command, raw)
    assert data["FPC 0"]["children"]["CPU"]["part_number"] == "RIOT-LITE"
    with pytest.raises(ParseError, match="unreadable"):
        runtime.parse("juniper_junos", command, raw + "\nunreadable")


def test_sparse_fpc(runtime: Muninn) -> None:
    """A missing CPU sample and a blank final column leave heap usage intact."""
    command = "show chassis fpc"
    raw = (
        _capture(command)
        .replace("Online", "In use")
        .replace("3         0", "          0")
    )
    raw = raw.replace("31          0", "31")
    slot = runtime.parse("juniper_junos", command, raw)["slots"]["0"]
    assert slot["state"] == "In use"
    assert "cpu_total_percent" not in slot and slot["cpu_interrupt_percent"] == 0
    assert "buffer_percent" not in slot and slot["heap_percent"] == 31


def test_sensor_columns(runtime: Muninn) -> None:
    """A full sensor name and blank status do not shift readings."""
    command = "show chassis environment"
    name = "A" * 31
    raw = _capture(command).replace("PSM 0".ljust(31), name, 1)
    raw = raw.replace("28 degrees", "-- degrees").replace(
        "OK         27", "           27", 1
    )
    raw = raw.replace("2760 RPM", "N/A RPM")
    wrapped = "FPC 0 " + "A" * 32
    raw = raw.replace("PSM 2".ljust(31), wrapped + "\n" + " " * 37, 1)
    classes = runtime.parse("juniper_junos", command, raw)["classes"]
    assert classes["Temp"][name] == {"status": "OK", "temperature_f": 82}
    assert classes["Temp"]["PSM 1"] == {"temperature_c": 27, "temperature_f": 80}
    assert classes["Temp"][wrapped]["temperature_c"] == 27
    assert classes["Fans"]["Fan Tray 0 Fan 1"] == {"status": "OK"}


def test_dc_columns(runtime: Muninn) -> None:
    """Each DC input and output reading can be absent independently."""
    command = "show chassis environment psm"
    raw = _capture(command).replace("11.20", "     ", 1).replace("23.30", "", 1)
    module = runtime.parse("juniper_junos", command, raw)["components"]["PSM 0"]
    assert module["dc_input"]["INP0"] == {"voltage_v": 50, "power_w": 560}
    assert "load_percent" not in module["dc_output"]


def test_short_wavelength_placeholder(runtime: Muninn) -> None:
    """The firmware still follows a missing wavelength."""
    command = "show chassis pic fpc-slot 0 pic-slot 0"
    raw = _capture(command).replace("1310 nm", "N/A", 1)
    port = runtime.parse("juniper_junos", command, raw)["ports"]["0"]
    assert "wavelength_nm" not in port and port["xcvr_firmware"] == "1.5"


def test_missing_sensor_values(runtime: Muninn) -> None:
    """Placeholders may replace a whole measurement including the units."""
    command = "show chassis environment fpc"
    raw = _capture(command).replace("27 degrees C / 80 degrees F", "N/A")
    fpc = runtime.parse("juniper_junos", command, raw.replace("1214 mV", "-"))[
        "components"
    ]["FPC 1"]
    assert fpc["temperatures"]["Intake"] == {}
    assert "1.2 V PFE 0" not in fpc["voltages_mv"]


def test_power_placeholders(runtime: Muninn) -> None:
    """Keep companion values on partially populated module, zone, and total lines."""
    command = "show chassis power"
    raw = _capture(command).replace("489.25 W", "--").replace("2100 W", "N/A W")
    raw = raw.replace("2968 W", "- W").replace("14700 W", "-- W")
    data = runtime.parse("juniper_junos", command, raw)
    module = data["modules"]["PSM 0"]
    assert "capacity_w" not in module and module["maximum_capacity_w"] == 2500
    assert (
        "power_w" not in module["dc_output"] and module["dc_output"]["current_a"] == 9.5
    )
    system = data["system"]
    assert "remaining_power_w" not in system["zones"]["Upper Zone"]
    assert "total_system_capacity_w" not in system
    assert system["maximum_system_capacity_w"] == 17500
    assert runtime.parse("juniper_junos", command, raw[raw.index("System:") :]) == {
        "system": system
    }


def test_empty_power_bay(runtime: Muninn) -> None:
    """Empty bays report an input state without DC measurements."""
    command = "show chassis power"
    raw = _capture(command)
    raw = (
        raw[: raw.index("PSM 1:")]
        + "PSM 1:\n  State:     Empty\n  Input:     Absent\n"
        + raw[raw.index("PSM 2:") :]
    )
    bay = runtime.parse("juniper_junos", command, raw)["modules"]["PSM 1"]
    assert bay == {"state": "Empty", "input": "Absent"}


@pytest.mark.parametrize(
    ("command", "before", "after", "path", "field"),
    [
        ("show chassis fpc detail", "Online", "Unknown", "slots/0", "state"),
        (
            "show chassis fpc pic-status",
            "Online       DPCE",
            "Initializing DPCE",
            "slots/0",
            "state",
        ),
        (
            "show chassis fabric summary",
            "Online   34",
            "Starting 34",
            "planes/1",
            "state",
        ),
        ("show chassis fabric plane", "ACTIVE", "Unknown", "planes/0", "state"),
        (
            "show chassis environment cb",
            "39 degrees",
            "-- degrees",
            "components/CB 0/temperatures/IntakeA-Zone0",
            "temperature_c",
        ),
        (
            "show chassis environment routing-engine",
            "Online Master",
            "Unknown",
            "components/Routing Engine 0",
            "state",
        ),
        (
            "show chassis routing-engine",
            "42 degrees",
            "N/A degrees",
            "slots/0",
            "temperature_c",
        ),
        (
            "show chassis routing-engine",
            "Master",
            "Unknown",
            "slots/0",
            "current_state",
        ),
        (
            "show chassis routing-engine",
            "19 percent",
            "-",
            "slots/0",
            "memory_utilization_percent",
        ),
        ("show version detail", "19.2R1.8", "--", "", "junos_version"),
    ],
)
def test_optional_fields(
    runtime: Muninn, command: str, before: str, after: str, path: str, field: str
) -> None:
    """Preserve full state words and omit unavailable fields."""
    raw = _capture(command).replace(before, after, 1)
    data = runtime.parse("juniper_junos", command, raw)
    for key in path.split("/") if path else []:
        data = data[key]
    if after.startswith(("Initializing", "Starting")):
        assert data[field] == after.split()[0]
    else:
        assert field not in data
