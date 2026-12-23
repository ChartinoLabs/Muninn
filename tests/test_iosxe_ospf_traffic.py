"""Process and error counters in IOS-XE 'show ip ospf traffic'."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

COMMAND = "show ip ospf traffic"
OUTPUT = (
    Path(__file__).parent / "parsers/iosxe/show_ip_ospf_traffic/002_no_errors/input.txt"
).read_text()


def test_second_process() -> None:
    """Every process keeps its own queues, interfaces and summary."""
    second = OUTPUT[OUTPUT.index("            OSPF Router with ID") :]
    second = second.replace("Process ID 1", "Process ID 2")
    second = second.replace("process ID 1", "process ID 2")
    second = second.replace("GigabitEthernet2", "GigabitEthernet3")
    second = second.replace("Nbr Ignored 0", "Nbr Ignored 7")
    result = Muninn().parse("iosxe", COMMAND, f"{OUTPUT}\n{second}")
    first = Muninn().parse("iosxe", COMMAND, OUTPUT)
    assert result["processes"]["1"] == first["processes"]["1"]
    assert result["processes"]["2"]["input_queue"]["limit"] == 0
    summary = result["processes"]["2"]["summary_traffic"]
    assert summary["header_errors"]["nbr_ignored"] == 7
    assert list(result["interfaces"]) == ["GigabitEthernet2", "GigabitEthernet3"]
    assert (
        result["interfaces"]["GigabitEthernet2"]
        == first["interfaces"]["GigabitEthernet2"]
    )


def test_unknown_error_counter_is_an_error() -> None:
    """A counter without a field isn't dropped."""
    with pytest.raises(ParseError, match="Invalid error counter"):
        Muninn().parse("iosxe", COMMAND, OUTPUT.replace("LLS 0", "New Counter 0"))


def test_global_statistics_only() -> None:
    """Output without any process or interface has only the global counters."""
    statistics = OUTPUT[: OUTPUT.index("            OSPF Router with ID")]
    result = Muninn().parse("iosxe", COMMAND, statistics)
    assert list(result) == ["global_counters"]
