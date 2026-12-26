"""Check IOS-XE memory and platform variations by editing captured rows."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

_ROOT = Path(__file__).parent / "iosxe"
_CALLS = "show platform software memory mdt-pubd RP active alloc callsite brief"


def _capture(command: str) -> str:
    """Read the first capture for a command."""
    directory = _ROOT / command.replace(" ", "_")
    if not directory.is_dir():
        directory = next(
            path.parent
            for path in _ROOT.glob("*/command.txt")
            if path.read_text().strip() == command
        )
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "command",
    [
        _CALLS,
        "show memory debug leaks chunks",
        "show platform software object-manager FP active statistics",
        "show platform hardware slot F0 serdes statistics internal",
        "show platform hardware cpp active infrastructure exmem statistics user",
    ],
)
def test_malformed_row(runtime: Muninn, command: str) -> None:
    """Report unexpected data in a known table or section."""
    output = _capture(command).rstrip() + "\nunreadable row"
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, output)


def test_repeated_callsite(runtime: Muninn) -> None:
    """Distinguish threads and reject a second row for the same pair."""
    output = _capture(_CALLS)
    line = output.splitlines()[-1]
    site, thread, *_ = line.split()
    command = "show platform software memory fed switch standby alloc callsite brief"
    other = line.replace(thread, "42").replace("29 ", "N/A ")
    result = runtime.parse("iosxe", command, output + "\n" + other)
    assert result["callsites"][site]["42"] == {"call_diff": 2}
    with pytest.raises(ParseError, match=site):
        runtime.parse("iosxe", command, output + "\n" + line)


def test_port_state(runtime: Muninn) -> None:
    """Retain new state words while omitting an unavailable speed."""
    command = "show platform software bp crimson content oper"
    output = _capture(command).replace("Up ", "Down ").replace("10gbps", "--")
    result = runtime.parse("iosxe", command, output)
    port = result["nodes"]["1"]["svl_ports"]["FiftyGigabitEthernet1/0/1"]
    assert port["status"] == "Down"
    assert "speed_gbps" not in port


def test_platform_alias_compatibility(runtime: Muninn) -> None:
    """Keep the released parser's handling of future fields and repeated labels."""
    command = "show memory platform information"
    output = _capture(command).replace(
        "Physical", "Future field: 42\nTotal: 1\nPhysical"
    )
    expected = runtime.parse("iosxe", command, _capture(command))
    for spelling in ("show memory platform", command):
        assert runtime.parse("iosxe", spelling, output) == expected


_MAC = 'show platform hardware subslot 0/0 module device "debug macflt show_range 0 1"'


@pytest.mark.parametrize(
    ("command", "value", "replacement", "path"),
    [
        (
            "test platform hardware fep switch 1 1 dump-statistics",
            "3216",
            "N/A",
            "fan_speed_rpm",
        ),
        (
            "show platform hardware iomd 1/0 ethernet_controllers phy 32 histogram",
            "0.575000",
            "--",
            "sides.LINE.3.3.eye_ratio",
        ),
        (_MAC, "TW2", "", "entries.0.interface"),
        (_MAC, "tcam-rule:0", "tcam-rule:--", "entries.0.tcam_rule"),
        (
            "show platform hardware slot F0 serdes statistics internal",
            "Local TX in sync",
            "Local TX -",
            "links.Network-Processor-0.local_tx",
        ),
        (
            "show platform software factory-reset secure log",
            "'Toshiba'",
            "'--'",
            "media.eMMC.mid",
        ),
        (
            "show memory debug leaks chunks",
            "(MallocLite)",
            "",
            "pools.Processor.chunk_elements.7F129EC22658.name",
        ),
        (
            "show memory debug leaks",
            "IOSD ipc task IOSD ipc task",
            "IOSD ipc task --",
            "pools.Processor.blocks.7F7AF0C6BA38.name",
        ),
        (
            "show platform software bp crimson content config",
            "1:0:13",
            "",
            "nodes.1.svl_ports.HundredGigabitEthernet1/0/13.slot,bay,port",
        ),
        (
            "show platform software bp crimson content config",
            "Aggregation",
            " " * 11,
            "nodes.1.mode",
        ),
        (
            "show platform software bp crimson content oper",
            "1         Aggregation",
            "          Aggregation",
            "nodes.1.domain",
        ),
        (
            "show platform software bp crimson content oper",
            "SFP-10GBase-CU1M",
            "",
            "nodes.1.svl_ports.FiftyGigabitEthernet1/0/1.type",
        ),
        (
            "show platform software bp crimson content oper",
            "10gbps",
            " " * 6,
            "nodes.1.svl_ports.FiftyGigabitEthernet1/0/1.speed_gbps",
        ),
        (
            "show platform software dbal smd R0 database all",
            "30",
            "  ",
            "databases.SMD_CONF.batches_done",
        ),
        (
            "show platform hardware qfp active feature firewall memory",
            "131070",
            " " * 6,
            "chunk_pools.scb.total_free",
        ),
        (
            "show platform hardware qfp active feature alg memory",
            "640",
            "   ",
            "pools.FTP pool.num_entries",
        ),
        (
            "show platform hardware cpp active infrastructure exmem statistics user",
            "217600",
            " " * 6,
            "qfps.0.IRAM.CPP_FIA.bytes_alloc",
        ),
        (_CALLS, "57407", " " * 5, "callsites.1085533185.24813.byte_diff"),
        (
            "show platform software memory mdt-pubd RP active alloc type data brief",
            "142113",
            "",
            "types.BYTE.frees",
        ),
    ],
)
def test_missing_fields(
    runtime: Muninn, command: str, value: str, replacement: str, path: str
) -> None:
    """Removing a reading leaves every other value in its original column."""
    output = _capture(command)
    expected = runtime.parse("iosxe", command, output)
    *keys, field = path.split(".")
    entry = expected
    for key in keys:
        entry = entry[key]
    for key in field.split(","):
        del entry[key]
    assert (
        runtime.parse("iosxe", command, output.replace(value, replacement, 1))
        == expected
    )


def test_component_identifiers(runtime: Muninn) -> None:
    """Keep leading zeros on component names and firmware versions."""
    command = "test platform software database get-n all ios_oper/component"
    output = (
        _capture(command)
        .replace("Fan1/1", "001")
        .replace("firmware_ver =", "firmware_ver = 01.20")
    )
    record = runtime.parse("iosxe", command, output)["records"]["0"]
    assert record["cname"]["value"] == "001"
    assert record["state_val.firmware_ver"]["value"] == "01.20"


def test_partial_mcu(runtime: Muninn) -> None:
    """Absent application and error counters do not imply empty collections."""
    command = "show platform software mcu switch 1 R0 manager 0"
    output = "\n".join(
        line for line in _capture(command).splitlines() if " cmd " not in line
    )
    assert (
        "applications" not in runtime.parse("iosxe", command, output)["managers"]["1"]
    )
    command = "show platform software mcu switch 1 R0 subordinate 0"
    output = _capture(command).partition("UART")[0]
    assert "errors" not in runtime.parse("iosxe", command, output)["subordinates"]["1"]


def test_long_port(runtime: Muninn) -> None:
    """A wrapped or full-width interface must not swallow the link ID."""
    command = "show platform software bp crimson content oper"
    name = "HundredGigabitEthernet1/0/1234"
    for separator in ("", "\n"):
        output = _capture(command).replace(
            "FiftyGigE1/0/1                ", name + separator
        )
        port = runtime.parse("iosxe", command, output)["nodes"]["1"]["svl_ports"][name]
        assert port["link"] == "1"


def test_wrapped_backtrace(runtime: Muninn) -> None:
    """Keep every frame when a long stack wraps at a frame boundary."""
    command = "show platform software memory re_mgr switch active R0 alloc backtrace"
    output = _capture(command)
    wrapped = output.replace(" re_mgr:", "\n  re_mgr:")
    assert runtime.parse("iosxe", command, wrapped) == runtime.parse(
        "iosxe", command, output
    )


def test_wrapped_module(runtime: Muninn) -> None:
    """A module can wrap before its counters."""
    command = "show platform software memory mdt-pubd RP active brief"
    name = "long_module_name_that_wraps"
    output = (
        _capture(command).replace("Summary", name + "\n").replace("364136", " " * 6)
    )
    entry = runtime.parse("iosxe", command, output)["modules"][name][0]
    assert entry == dict(allocated=420136, allocations=3706, frees=206)


def test_wrapped_pool(runtime: Muninn) -> None:
    """Only a numeric continuation belongs to a wrapped pool name."""
    command = "show platform hardware qfp active feature firewall memory"
    output = _capture(command)
    wrapped = output.replace("scb        2", "a long pool name\n  2", 1)
    assert (
        runtime.parse("iosxe", command, wrapped)["chunk_pools"]["a long pool name"][
            "allocated"
        ]
        == 2
    )
    with pytest.raises(ParseError, match="unreadable row"):
        runtime.parse("iosxe", command, output.replace("scb", "unreadable row\nscb", 1))


def test_aligned_leak(runtime: Muninn) -> None:
    """A blank name leaves the multiword allocator intact without progress text."""
    command = "show memory debug leaks"
    output = _capture(command).replace("Adding blocks for GD...", "")
    header = next(
        line for line in _capture(command + " chunks").splitlines() if "PID" in line
    )
    row = next(line for line in output.splitlines() if "IOSD" in line)
    prefix = row.partition("IOSD")[0].ljust(header.index("Alloc-Proc"))
    aligned = (
        (prefix + "IOSD ipc task").ljust(header.index("Alloc_pc"))
        + ":"
        + row.split(":")[1]
    )
    output = output.replace(
        "Address Size PID Alloc-Proc Name Alloc_pc", header
    ).replace(row, aligned)
    block = runtime.parse("iosxe", command, output)["pools"]["Processor"]["blocks"][
        row.split()[0]
    ]
    assert block["alloc_proc"] == "IOSD ipc task"
    assert "name" not in block


@pytest.mark.parametrize(
    ("command", "column"),
    [
        (
            "show platform software memory mdt-pubd RP active brief",
            "Summary                 ",
        ),
        (
            "show platform hardware qfp active feature alg memory",
            "FTP pool                 ",
        ),
        (
            "show platform software dbal smd R0 database all",
            "SMD_CONF                  ",
        ),
    ],
)
def test_full_name_column(runtime: Muninn, command: str, column: str) -> None:
    """The first count must survive a filled name column or a line wrap."""
    output = _capture(command)
    name = "long_name".ljust(len(column), "x")
    expected = next(iter(runtime.parse("iosxe", command, output).values()))[
        column.strip()
    ]
    if "dbal" in command:
        name += "more"
        replacement = name + "\n"
    else:
        replacement = name
    result = runtime.parse("iosxe", command, output.replace(column, replacement, 1))
    assert next(iter(result.values()))[name] == expected
