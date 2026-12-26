"""Read per-interface Junos service accounting reports."""

import re

from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import insert, interface_name, output_lines

# Printed label -> result field and optional printed unit.
Fields = dict[str, tuple[str, str]]


def _value(raw: str, unit: str, line: str) -> int | bool:
    if unit == "yes/no":
        if raw.lower() in {"yes", "no"}:
            return raw.lower() == "yes"
    elif raw.endswith(unit) and raw.removesuffix(unit).isdecimal():
        return int(raw.removesuffix(unit))
    raise ValueError(f"Invalid accounting value: {line}")


def _add_fields(
    current: dict[str, int | bool], text: str, fields: Fields, line: str
) -> None:
    for pair in re.split(r",\s*", text):
        label, _, raw = pair.partition(":")
        raw = raw.strip()
        if label not in fields or not raw:
            raise ValueError(f"Invalid accounting row: {line}")
        field, unit = fields[label]
        if populated(raw.removesuffix(unit)):
            insert(current, field, _value(raw, unit, line), line)


def read_interfaces(
    output: str, command: str, heading: str, fields: Fields
) -> dict[str, dict[str, int | bool]]:
    """Start each block at its interface and validate all comma-separated fields."""
    lines = output_lines(output, command)
    interfaces: dict[str, dict[str, int | bool]] = {}
    header = (
        re.compile(r"(\S+-\d+/\d+/\d+)")
        if heading == "CPU utilization"
        else re.compile(r"Service Accounting interface:\s*([^\s,]+)(?:,\s*(.+))?")
    )
    current = None
    for line in lines:
        if heading and line == heading:
            current = None
        elif match := header.fullmatch(line):
            name = interface_name(match[1])
            current = {}
            insert(interfaces, name, current, line)
            if match.lastindex == 2:
                _add_fields(current, match[2], fields, line)
        elif current is not None:
            _add_fields(current, line, fields, line)
        else:
            raise ValueError(f"Missing accounting interface: {line}")
    if not interfaces or not all(interfaces.values()):
        raise ValueError("Missing service accounting data")
    return interfaces
