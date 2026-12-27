"""Read IOS-XE FED Insight pipe tables and their multiline labeled cells."""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache
from typing import Annotated, TypeVar, cast, get_type_hints

from muninn.os import OS
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import add, cli_lines, is_placeholder
from muninn.parsers.iosxe._qfp_fields import flag
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME_RE
from muninn.schema import SchemaDoc
from muninn.utils import canonical_interface_name

SWITCH = r"show platform hardware fed switch (?P<switch>[^\s|]+) fwd-asic insight "
MODE = r"show platform hardware fed (?P<mode>active|standby) fwd-asic insight "
SWITCH_DOC = "show platform hardware fed switch <switch> fwd-asic insight "
MODE_DOC = "show platform hardware fed <mode> fwd-asic insight "

VrfGid = Annotated[str, SchemaDoc("VRF global ID.")]
SwitchGid = Annotated[str, SchemaDoc("Layer 2 switch global ID.")]
LagGid = Annotated[str, SchemaDoc("Link aggregation group global ID.")]
PortOid = Annotated[str, SchemaDoc("Port object ID.")]
PortGid = Annotated[str, SchemaDoc("Layer 3 port global ID.")]
AcGid = Annotated[str, SchemaDoc("Attachment circuit global ID.")]
MirrorGid = Annotated[str, SchemaDoc("Mirror command global ID.")]
GroupGid = Annotated[str, SchemaDoc("Multicast group global ID.")]
MemberIndex = Annotated[str, SchemaDoc("Member index within the group.")]
IpVersion = Annotated[str, SchemaDoc("IP version number.")]
IDENTIFIER = r"(?:\d+|0x[\da-fA-F]+)"
_BORDER = r"\+[-+]+"
_T = TypeVar("_T")
_kinds = cache(get_type_hints)


def insight_lines(output: str) -> Lines:
    """Remove the optional dashed command banner, echo, and trailing prompt."""
    lines = Lines.from_rows(cli_lines(output))
    lines.take(r"-+ show platform hardware fed .+ -+")
    return lines


def device_id(lines: Lines) -> str | None:
    """Read a reported IPsec table device ID without assuming a default."""
    return lines.value(rf"device id:\s*({IDENTIFIER}|{PLACEHOLDER})")


def _data_line(lines: Lines) -> str:
    """Rejoin a terminal wrap inside a cell without consuming the next row."""
    line = lines.rows.popleft()
    if (
        line.startswith("|")
        and not line.endswith("|")
        and not lines.next_line.startswith(("|", "+"))
        and lines.next_line.endswith("|")
    ):
        line += lines.rows.popleft()
    return line


def _cells(line: str) -> list[str]:
    if not line.startswith("|") or not line.endswith("|"):
        raise ValueError(f"Invalid Insight row: {line}")
    return [value.strip() for value in line[1:-1].split("|")]


def _scalar(name: str, value: str, kind: object) -> object:
    if kind is int and value.isdecimal():
        return int(value)
    if kind in (float, float | str) and re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        return float(value)
    if kind == int | str:
        return int(value) if value.isdecimal() else value
    if kind == bool | str:
        return flag(value)
    if kind in (str, float | str):
        if name.endswith("_cookie") and INTERFACE_NAME_RE.fullmatch(value):
            return canonical_interface_name(value, os=OS.CISCO_IOSXE)
        if name.endswith(("_gid", "_oid", "_id")) and not re.fullmatch(
            IDENTIFIER, value
        ):
            raise ValueError(f"Invalid {name}")
        return value
    raise ValueError(f"Invalid {name}")


@dataclass
class Row:
    """A complete record, retaining the original lines for diagnostics."""

    line: str
    fields: dict[str, str]

    def key(self, name: str, pattern: str = IDENTIFIER) -> str:
        """Consume a required identifier without converting its representation."""
        value = self.fields.pop(name, "")
        if is_placeholder(value) or not re.fullmatch(pattern, value):
            raise ValueError(f"Invalid {name}: {self.line}")
        return value

    def entry(self, schema: type[_T], **converters: Callable[[str], object]) -> _T:
        """Convert remaining columns according to the command's entry schema."""
        kinds = _kinds(schema)
        result: dict[str, object] = {}
        for name, value in self.fields.items():
            if name not in kinds:
                raise ValueError(f"Unexpected {name}: {self.line}")
            # NONE is an explicit mode for FEC, flow control, and similar settings.
            if is_placeholder(value) and not (
                value == "NONE" and name.endswith("_mode")
            ):
                continue
            try:
                convert = converters.get(name)
                parsed = (
                    convert(value) if convert else _scalar(name, value, kinds[name])
                )
                if parsed is not None:
                    result[name] = parsed
            except ValueError as exc:
                raise ValueError(f"Invalid {name}: {self.line}") from exc
        return cast(_T, result)


def table(lines: Lines, *layouts: str) -> Iterator[Row]:
    """Read one bordered table, keeping empty cells in their printed positions."""
    lines.expect(_BORDER)
    header = lines.expect(r"\|.*\|")[0]
    names = [re.sub(r"[- /]+", "_", h.lower()) for h in _cells(header)]
    if " ".join(names) not in layouts:
        raise ValueError(f"Unexpected Insight header: {header}")
    lines.expect(_BORDER)
    found = False
    while lines.rows and not lines.take(_BORDER):
        line = _data_line(lines)
        cells = _cells(line)
        if len(cells) != len(names):
            raise ValueError(f"Wrong Insight column count: {line}")
        if any(cells):
            found = True
            yield Row(line, dict(zip(names, cells, strict=True)))
    if not found:
        raise ValueError(f"No data under {header}")


def rows(output: str, *layouts: str) -> Iterator[Row]:
    """Require the whole output to be one table."""
    lines = insight_lines(output)
    yield from table(lines, *layouts)
    lines.finish()


def records(output: str, columns: dict[str, str], start: str) -> Iterator[Row]:
    """Collect labeled cells until the first label of the next record.

    Blank spacer rows are sometimes missing between two attachment circuits.
    """
    record = Row("", {})
    for row in rows(output, " ".join(columns)):
        for column, cell in row.fields.items():
            if not cell:
                continue
            name, sep, value = cell.partition(":")
            if not sep or name not in columns[column].split():
                raise ValueError(f"Invalid {column}: {row.line}")
            if name == start and record.fields:
                yield record
                record = Row("", {})
            if not record.fields and name != start:
                raise ValueError(f"Expected {start}: {row.line}")
            add(record.fields, name, value.strip(), row.line)
        record.line += row.line + "\n"
    yield record


def counter_data(value: str) -> list[int]:
    """Keep the ordered counter readings without inferring their units."""
    if not re.fullmatch(r"\[\d+(?:,\s*\d+)*\]", value):
        raise ValueError("Expected bracketed counters")
    return [int(item) for item in value[1:-1].split(",")]


def associations(value: str) -> list[str]:
    """Read SPIs, including the trailing comma on single ingress associations."""
    if not re.fullmatch(rf"{IDENTIFIER}(?:,\s*{IDENTIFIER})*,?", value):
        raise ValueError("Expected comma-separated SPIs")
    return [item.strip() for item in value.rstrip(",").split(",")]
