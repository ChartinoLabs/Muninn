"""Parse IOS-XR show frequency synchronization interfaces brief."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import Lines, check_new, placeholder, without_prompt

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_frequency_synchronization_interfaces_brief import (  # noqa: E501
        ShowFrequencySynchronizationInterfacesBriefResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """Selection flags, quality levels, and output source."""

    flags: str
    received_ql: str
    used_ql: str
    priority: int
    sent_ql: str
    output_driven_by: str
    source_location: str


class ShowFrequencySynchronizationInterfacesBriefResult(TypedDict):
    """Frequency synchronization summary by interface."""

    interfaces: dict[InterfaceName, Interface]


def _row(lines: Lines, starts: list[int]) -> tuple[str, str, str, list[str]]:
    """Preserve empty QL columns and join a wrapped interface to its values."""
    line = " " * lines.indent + lines.require(".+")[0]
    match = re.match(rf"\s*(?:(\S+)\s+)?({INTERFACE_NAME})(?=\s|$)", line)
    if not match:
        raise ValueError(f"Invalid synchronization row: {line}")
    flags, name = match.groups()
    values = line[match.end() :]
    if not values and lines.line and lines.indent:
        values = " " * lines.indent + lines.require(".+")[0]
        line = line + "\n" + values
    else:
        values = " " * match.end() + values
    cells = values.split(maxsplit=4)
    if len(cells) < 5 or cells[-1].startswith("["):
        cells = [values[a:b].strip() for a, b in zip(starts, starts[1:], strict=False)]
        cells.append(values[starts[-1] :].strip())
    if not any(cells) or any(" " in cell for cell in cells[:4]):
        raise ValueError(f"Invalid synchronization row: {line}")
    return line, flags or "", name, cells


def _interface(line: str, flags: str, cells: list[str]) -> Interface:
    received, used, priority, sent, output = cells
    match = re.fullmatch(r"([^\s\[\]]+)?(?:\s*\[([^]]+)\])?", output)
    if not match:
        raise ValueError(f"Invalid synchronization source: {line}")
    source, location = match.groups()
    entry: Interface = {}
    if flags and not placeholder(flags):
        entry["flags"] = flags
    if received and not placeholder(received):
        entry["received_ql"] = received
    if used and not placeholder(used):
        entry["used_ql"] = used
    if priority and not placeholder(priority):
        if not priority.isdigit():
            raise ValueError(f"Invalid priority: {line}")
        entry["priority"] = int(priority)
    if sent and not placeholder(sent):
        entry["sent_ql"] = sent
    if source and not placeholder(source):
        entry["output_driven_by"] = canonical_interface_name(source, os=OS.CISCO_IOSXR)
    if location and not placeholder(location):
        entry["source_location"] = location
    return entry


@register(OS.CISCO_IOSXR, "show frequency synchronization interfaces brief")
class ShowFrequencySynchronizationInterfacesBriefParser(
    BaseParser[
        ShowFrequencySynchronizationInterfacesBriefResult,
        "ShowFrequencySynchronizationInterfacesBriefResultWithNulls",
    ]
):
    """Parse show frequency synchronization interfaces brief."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowFrequencySynchronizationInterfacesBriefResult:
        """Read show frequency synchronization interfaces brief output."""
        lines = Lines(without_prompt(output))
        if lines.take(r"Flags:\s+.+"):
            lines.require(r"d - SSM Disabled\s+x - Peer timed out\s+i - Init state")
            lines.require("s - Output squelched")
        lines.require(r"Fl\s+Interface\s+QLrcv QLuse Pri QLsnd Output driven by")
        divider = lines.require(r"=+(?:\s+=+){6}")[0]
        starts = [m.start() for m in re.finditer("=+", divider)][2:]
        interfaces: dict[str, Interface] = {}
        while lines.line:
            line, flags, name, cells = _row(lines, starts)
            name = canonical_interface_name(name, os=OS.CISCO_IOSXR)
            entry = _interface(line, flags, cells)
            check_new(interfaces, name, line)
            interfaces[name] = entry
        if not interfaces:
            raise ValueError("No synchronization interfaces")
        return {"interfaces": interfaces}
