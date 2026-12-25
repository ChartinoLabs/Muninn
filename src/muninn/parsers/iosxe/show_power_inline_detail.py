"""Parse IOS-XE show power inline <interface> detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import interface_key, reported
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_power_inline_detail import (
        ShowPowerInlineDetailResultWithNulls,
    )


class PowerAllocated(TypedDict, total=False):
    """Configured and available power."""

    admin_value: float
    power_drawn_from_source: float
    power_available_to_device: float
    allocated_power_alt_a_b: float


class ActualConsumption(TypedDict, total=False):
    """Power measured at the port."""

    measured_at_port_w: float
    maximum_power_drawn: float


class Negotiation(TypedDict, total=False):
    """LLDP values in one direction."""

    power_type: str
    power_source: str
    power_priority: str
    requested_power_w: float
    allocated_power_w: float


class LldpPowerNegotiation(TypedDict, total=False):
    """Reported negotiation values by direction."""

    sent_to_pd: Negotiation
    received_from_pd: Negotiation


class InterfaceEntry(TypedDict, total=False):
    """Inline power state, limits, counters, and negotiation."""

    inline_power_mode: str
    operational_status: str
    device_detected: str
    device_type: str
    connection_check: str
    ieee_class: str
    physical_assigned_class: str
    discovery_mechanism_used_configured: str
    police: str
    lldp_port_shutdown_time_requested_seconds: int
    lldp_port_shutdown_time_remaining_seconds: int
    power_allocated: PowerAllocated
    actual_consumption: ActualConsumption
    absent_counter: int
    over_current_counter: int
    short_current_counter: int
    invalid_signature_counter: int
    power_denied_counter: int
    power_negotiation_used: str
    lldp_power_negotiation: LldpPowerNegotiation
    four_pair_poe_supported: str
    spare_pair_power_enabled: str
    four_pair_pd_architecture: str
    perpetual_poe_enabled: str
    fast_poe_enabled: str
    meter_start_time: str
    metered_energy_value_watt_seconds: float


class ShowPowerInlineDetailResult(TypedDict):
    """Inline power details by interface."""

    interfaces: dict[InterfaceName, InterfaceEntry]


_TEXT = {
    "Inline Power Mode": "inline_power_mode",
    "Operational status": "operational_status",
    "Operational status (Alt-A,B)": "operational_status",
    "Device Detected": "device_detected",
    "Device Type": "device_type",
    "Connection Check": "connection_check",
    "IEEE Class": "ieee_class",
    "IEEE Class (Alt-A,B)": "ieee_class",
    "Physical Assigned Class (Alt-A,B)": "physical_assigned_class",
    "Discovery mechanism used/configured": "discovery_mechanism_used_configured",
    "Police": "police",
    "Power Negotiation Used": "power_negotiation_used",
    "Four-Pair PoE Supported": "four_pair_poe_supported",
    "Spare Pair Power Enabled": "spare_pair_power_enabled",
    "Four-Pair PD Architecture": "four_pair_pd_architecture",
    "Perpetual POE Enabled": "perpetual_poe_enabled",
    "Fast POE Enabled": "fast_poe_enabled",
    "Meter Start Time": "meter_start_time",
}
_COUNTERS = {
    "Absent Counter": "absent_counter",
    "Over Current Counter": "over_current_counter",
    "Short Current Counter": "short_current_counter",
    "Invalid Signature Counter": "invalid_signature_counter",
    "Power Denied Counter": "power_denied_counter",
}
_TIMES = {
    "LLDP port shutdown time requested": "lldp_port_shutdown_time_requested_seconds",
    "LLDP port shutdown time remaining": "lldp_port_shutdown_time_remaining_seconds",
}
_ALLOCATION = {
    "Admin Value": "admin_value",
    "Power drawn from the source": "power_drawn_from_source",
    "Power available to the device": "power_available_to_device",
    "Allocated Power (Alt-A,B)": "allocated_power_alt_a_b",
}
_CONSUMPTION = {
    "Measured at the port": "measured_at_port_w",
    "Measured at the port(watts) (Alt-A,B)": "measured_at_port_w",
    "Maximum Power drawn by the device since powered on": "maximum_power_drawn",
}
_LLDP = {
    "Power Type": "power_type",
    "Power Source": "power_source",
    "Power Priority": "power_priority",
    "Requested Power(W)": "requested_power_w",
    "Allocated Power(W)": "allocated_power_w",
}


def _watts(value: str, line: str) -> float:
    if not re.fullmatch(r"\d+(?:\.\d+)?", value):
        raise ValueError(f"Invalid power: {line}")
    return float(value)


def _power(lines: Lines, labels: dict[str, str]) -> dict[str, float]:
    fields: dict[str, float] = {}
    seen: set[str] = set()
    while (label := lines.next_line.partition(":")[0]) in labels:
        line = lines.rows.popleft()
        _, sep, raw = line.partition(":")
        if not sep or labels[label] in seen:
            raise ValueError(f"Invalid power field: {line}")
        seen.add(labels[label])
        value = raw.strip()
        if reported(value):
            fields[labels[label]] = _watts(value, line)
    return fields


def _negotiation(lines: Lines, header: str) -> LldpPowerNegotiation:
    sent: dict[str, object] = {}
    received: dict[str, object] = {}
    seen: set[str] = set()
    while (label := lines.next_line.partition(":")[0]) in _LLDP:
        line = lines.rows.popleft()
        _, sep, cells = line.partition(":")
        if not sep:
            raise ValueError(f"Invalid LLDP negotiation: {line}")
        values = re.split(r"\s{2,}", cells.strip())
        if len(values) == 1:
            start = len(line) - len(cells.lstrip())
            midpoint = (header.index("--Sent") + header.index("--Rcvd")) // 2
            values.insert(0 if start > midpoint else 1, "")
        if label in seen or len(values) != 2:
            raise ValueError(f"Invalid LLDP negotiation: {line}")
        seen.add(label)
        for fields, value in zip((sent, received), values, strict=True):
            if reported(value):
                fields[_LLDP[label]] = (
                    _watts(value, line) if label.endswith("(W)") else value
                )
    result = LldpPowerNegotiation()
    if sent:
        result["sent_to_pd"] = cast(Negotiation, sent)
    if received:
        result["received_from_pd"] = cast(Negotiation, received)
    return result


def _field(line: str) -> tuple[str, object]:
    label, sep, value = line.partition(":")
    value = value.strip()
    if not sep:
        raise ValueError(f"Missing inline power value: {line}")
    if label in _TEXT:
        return _TEXT[label], value
    if label in _COUNTERS:
        if not reported(value):
            return _COUNTERS[label], value
        if value.isdecimal():
            return _COUNTERS[label], int(value)
    if label in _TIMES:
        seconds = value.removesuffix(" seconds")
        if not reported(seconds):
            return _TIMES[label], seconds
        if seconds.isdecimal() and value.endswith(" seconds"):
            return _TIMES[label], int(seconds)
    if label == "Metered Energy Value(WattSec)":
        return "metered_energy_value_watt_seconds", (
            _watts(value, line) if reported(value) else value
        )
    raise ValueError(f"Invalid inline power field: {line}")


def _detail(lines: Lines) -> InterfaceEntry:
    fields: dict[str, object] = {}
    while lines.rows:
        line = lines.rows.popleft()
        if line == "Power Allocated":
            add(fields, "power_allocated", _power(lines, _ALLOCATION), line)
        elif line == "Actual consumption":
            add(fields, "actual_consumption", _power(lines, _CONSUMPTION), line)
        elif re.fullmatch(
            r"LLDP Power Negotiation\s+--Sent to PD--\s+--Rcvd from PD--", line
        ):
            add(fields, "lldp_power_negotiation", _negotiation(lines, line), line)
        else:
            key, value = _field(line)
            add(fields, key, value, line)
    entry = {
        k: v
        for k, v in fields.items()
        if v != {} and (not isinstance(v, str) or reported(v))
    }
    if not entry:
        raise ValueError("Missing inline power details")
    return cast(InterfaceEntry, entry)


@register(
    OS.CISCO_IOSXE,
    rf"show power inline (?P<interface>{INTERFACE_ARGUMENT}) detail",
    doc_template="show power inline <interface> detail",
)
class ShowPowerInlineDetailParser(
    BaseParser[ShowPowerInlineDetailResult, "ShowPowerInlineDetailResultWithNulls"]
):
    """Parse show power inline <interface> detail output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.POE, ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowPowerInlineDetailResult:
        """Extract the reported values."""
        interfaces: dict[str, InterfaceEntry] = {}
        for header, rows in blocks(
            cli_lines(output), rf"Interface:\s*({INTERFACE_NAME})"
        ):
            name = interface_key(header, interfaces)
            interfaces[name] = _detail(Lines.from_rows(rows))
        if not interfaces:
            raise ValueError("Missing inline power interfaces")
        return {"interfaces": interfaces}
