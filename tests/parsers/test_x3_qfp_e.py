"""Check malformed, repeated, and missing values in IOS-XE QFP reports."""

from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError
from muninn.models.iosxe.show_platform_hardware_qfp_active_infrastructure_bqs_queue_output_default import (  # noqa: E501
    ShowQfpBqsQueueOutputDefaultModel,
)
from muninn.models.iosxe.show_platform_hardware_qfp_active_infrastructure_bqs_schedule_output_default_interface import (  # noqa: E501
    ShowQfpBqsScheduleOutputDefaultModel,
)

_PREFIX = "show platform hardware qfp active "
_CLIENT = "feature sdwan client interface GigabitEthernet1"
_FEC = "feature sdwan datapath fec session summary"
_CLEAR = "interface all statistics drop_summary subinterface clear_drop"
_PUNT = "infrastructure punt statistics type per-cause clear"
_QUEUE = "infrastructure bqs queue output default interface GigabitEthernet4"
_SCHEDULE = "infrastructure bqs schedule output default interface GigabitEthernet1"
_CHAIN = "feature sdwan datapath service-chain stats"
_TUNNEL = "feature tunnel interface Tunnel1"


def _capture(suffix: str, case: str = "001") -> str:
    directory = (_PREFIX + suffix).lower().replace(" ", "_")
    return next(
        (Path(__file__).parent / "iosxe" / directory).glob(f"{case}_*/input.txt")
    ).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "feature nat66 datapath statistics",
        _CLIENT,
        "feature sdwan datapath fec global",
        _FEC,
        _CHAIN,
        "feature td datapath statistics",
        _TUNNEL,
        "feature uni-sr",
        _QUEUE,
        _SCHEDULE,
        _PUNT,
        "interface all statistics",
    ],
)
def test_unreadable_row(suffix: str) -> None:
    """Identify an invalid row after a valid section."""
    output = _capture(suffix).rstrip().removesuffix("R1#")
    with pytest.raises(ParseError, match="bad row"):
        Muninn().parse("iosxe", _PREFIX + suffix, output + "\nbad row")


def test_client_state() -> None:
    """Keep unfamiliar states and omit unreported settings."""
    output = _capture(_CLIENT).replace("gold", "not set").replace("Yes", "Down")
    result = Muninn().parse(
        "iosxe", _PREFIX + "feature sdwan client interface Gi2", output
    )
    assert "interface_color" not in result
    assert result["wan_interface"] == result["services"]["all"] == "Down"


def test_window_with_missing_pointer() -> None:
    """A truncated window must not create a new tunnel."""
    output = _capture(_FEC).replace("0xC8584B00", "")
    with pytest.raises(ParseError, match="454 +0X2"):
        Muninn().parse("iosxe", _PREFIX + _FEC, output)


def test_duplicate_interface() -> None:
    """Reject a repeated interface after expanding its name."""
    output = _capture(_CLEAR) + "\nGi0/0/0 10 20"
    with pytest.raises(ParseError, match="Gi0/0/0 10 20"):
        Muninn().parse("iosxe", _PREFIX + _CLEAR, output)


def test_zero_drops() -> None:
    """Recognize the captured all-zero reply with its command echo."""
    command = _PREFIX + _CLEAR
    with pytest.raises(EmptyOutputError):
        Muninn().parse("iosxe", command, command + "\nThe drop stats were all zero\n")


@pytest.mark.parametrize("suffix", [_CLIENT, _TUNNEL, _QUEUE, _SCHEDULE])
def test_attached_pipe(suffix: str) -> None:
    """A pipe cannot become part of an interface argument."""
    with pytest.raises(ParserNotFoundError):
        Muninn().parse("iosxe", _PREFIX + suffix + "|count", _capture(suffix))


def test_blank_nat_counter() -> None:
    """Retain the other member of a labeled pair."""
    suffix = "feature nat66 datapath statistics"
    output = _capture(suffix).replace("1050", "")
    result = Muninn().parse("iosxe", _PREFIX + suffix, output)
    assert "in2out_pkts" not in result
    assert result["out2in_pkts"] == 174


def test_blank_reconstruct() -> None:
    """A session can have a blank last count before its windows."""
    output = _capture(_FEC).replace("1441      1", "1441")
    session = Muninn().parse("iosxe", _PREFIX + _FEC, output)["sessions"]["29"]
    assert "reconstruct" not in session
    assert session["rx_parity"] == 1441 and "0" in session["windows"]


def test_blank_chain_counts() -> None:
    """Only omit the blank global and service counts."""
    output = _capture(_CHAIN).replace("56068", "", 2)
    chain = Muninn().parse("iosxe", _PREFIX + _CHAIN, output)["service_chains"]["1"]
    assert "global_stats" not in chain
    assert chain["services"]["Firewall"] == {"rx_pkt": 56068}


def test_blank_rule_fields() -> None:
    """A blank prefix is not a new VIF heading."""
    suffix = "feature uni-sr"
    output = _capture(suffix).replace("33.0.0.0/24", "").replace("octets 0", "octets")
    result = Muninn().parse("iosxe", _PREFIX + suffix, output)
    rule = result["interfaces"]["Vif1"]["0x00000000e9d2fd00"]
    assert "prefix" not in rule
    assert rule["replica_nodes"]["0x00000000ed1a5500"]["match"] == {"packets": 0}


def test_sparse_schedule() -> None:
    """Keep the schedule index even without handles or a control block."""
    output = _capture(_SCHEDULE).split("PARQ")[0].replace("0.0 if_h: 6", " if_h:")
    result = Muninn().parse("iosxe", _PREFIX + _SCHEDULE, output)
    model = ShowQfpBqsScheduleOutputDefaultModel.parse(output)
    assert model.model_dump(exclude_unset=True) == result
    assert result["interfaces"]["GigabitEthernet1"] == {
        "num_queues_schedules": 1,
        "schedules": {"0": {"sid": "0x8b", "name": "GigabitEthernet1"}},
    }


@pytest.mark.parametrize("key", ["rx_pkts", "tx_pkts"])
def test_wrapped_sparse_summary(key: str) -> None:
    """The remaining count stays in its column below a wrapped name."""
    output = _capture(_CLEAR)
    row = next(line for line in output.splitlines() if "1179" in line)
    name = "FourHundredGigabitEthernet1/0/0/0.1337"
    end = 55 if key == "rx_pkts" else 75
    output = output.replace(row, f"{name}\n{1179:>{end}}")
    result = Muninn().parse("iosxe", _PREFIX + _CLEAR, output)
    assert result["drop_stats_summary"]["interfaces"][name] == {key: 1179}


@pytest.mark.parametrize("rx, tx", [("12", "37"), ("", "37"), ("12", "")])
def test_overflowing_cause(rx: str, tx: str) -> None:
    """Keep the numeric name suffix out of both packet counts."""
    output = _capture(_PUNT)
    row = next(line for line in output.splitlines() if "003 " in line)
    name = "Layer2 control and legacy traffic on port 2"
    output = output.replace(row, f"  003         {name} {rx:<22}{tx}")
    cause = Muninn().parse("iosxe", _PREFIX + _PUNT, output)["punt"]["counters"]["003"]
    assert cause["cause_name"] == name
    assert cause.get("packets_received") == (12 if rx else None)
    assert cause.get("packets_transmitted") == (37 if tx else None)


def test_extra_cause_counters() -> None:
    """A complete row cannot absorb a stray continuation."""
    output = _capture(_PUNT).rstrip() + "\n" + " " * 56 + "123"
    with pytest.raises(ParseError, match="123"):
        Muninn().parse("iosxe", _PREFIX + _PUNT, output)


@pytest.mark.parametrize("suffix, cut", [(_CHAIN, "Global stats"), (_PUNT, "003 ")])
def test_truncated_section(suffix: str, cut: str) -> None:
    """Reject a heading with all its data cut off."""
    with pytest.raises(ParseError):
        Muninn().parse("iosxe", _PREFIX + suffix, _capture(suffix).split(cut)[0])


def test_blank_td_counter_without_colon() -> None:
    """Keep adjacent counters when the final value is blank."""
    suffix = "feature td datapath statistics"
    output = _capture(suffix, "002").replace(
        "L2_not_supported      0", "L2_not_supported"
    )
    errors = Muninn().parse("iosxe", _PREFIX + suffix, output)["events_errors"]
    assert "l2_not_supported" not in errors
    assert errors["punt_err"] == errors["first_pkt_non_syn"] == 0


def test_blank_punt_cause_count() -> None:
    """Retain counter rows when the number of causes is unreported."""
    output = _capture(_PUNT).replace("165", "")
    punt = Muninn().parse("iosxe", _PREFIX + _PUNT, output)["punt"]
    assert "number_of_causes" not in punt
    assert punt["counters"]["003"]["packets_received"] == 859


def test_queue_without_control() -> None:
    """The generated model accepts statistics without software control."""
    text = _capture(_QUEUE)
    output = text.split("PARQ")[0] + "Statistics:" + text.split("Statistics:")[1]
    model = ShowQfpBqsQueueOutputDefaultModel.parse(output)
    queue = model.interfaces["GigabitEthernet4"].queues["0"]
    assert queue.software_control_info is None
    assert queue.statistics is not None
