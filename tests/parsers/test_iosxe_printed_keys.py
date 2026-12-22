"""IOS-XE keys in partial tables and mixed output."""

from pathlib import Path

from muninn import Muninn

_FIXTURES = Path(__file__).parent / "iosxe"


def test_power_before_switch_heading() -> None:
    """An explicit switch 1 must not overwrite unlabelled rows."""
    output = (_FIXTURES / "show_power/002_single_switch/input.txt").read_text()
    headed = output.replace("1100 W", "900 W")
    result = Muninn().parse(
        "ios-xe", "show power detail", f"{output}\nSwitch:1\n{headed}"
    )
    assert result["power_supplies"]["PS1"]["capacity_watts"] == 1100
    assert result["switches"]["1"]["power_supplies"]["PS1"]["capacity_watts"] == 900


def test_vty_line_numbers() -> None:
    """A filtered table can have gaps and different TTY and line numbers."""
    rows = (_FIXTURES / "show_vty_lines/001_c8000v/input.txt").read_text().splitlines()
    output = "\n".join(
        [
            rows[1].replace("435  435", "435  500"),
            rows[3],
            rows[4].replace("438  438", "438"),
        ]
    )
    result = Muninn().parse("ios-xe", "show line | include VTY", output)
    assert result["vty_lines"] == {"500": {"tty": 435}, "437": {}, "438": {}}


def test_named_snmp_context() -> None:
    """A literal <default> name can coexist with the unspecified context."""
    output = (_FIXTURES / "show_snmp_group/001_iol/input.txt").read_text()
    block = output.split("\n\n")[0]
    named = block.replace("<no context specified>", "<default>")
    result = Muninn().parse("ios-xe", "show snmp group", f"{block}\n\n{named}")
    contexts = result["groups"]["OBSERVERS"]["v3 noauth"]
    assert contexts["<default>"]["context_name"] == "<default>"
    assert "<no context specified>" in contexts


def test_pppatm_session_id_without_echo() -> None:
    """An available session ID takes precedence over the interface."""
    output = (_FIXTURES / "show_pppatm_session/001_basic/input.txt").read_text()
    output = output.partition("\n")[2].replace("N/A", "123")
    result = Muninn().parse("ios-xe", "show pppatm session", output)
    assert result["sessions"]["123"]["atm_intf"] == "ATM0/2/0.20"
    assert "summary_lines" not in result
