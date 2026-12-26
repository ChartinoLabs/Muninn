"""Parse IOS-XE 'show umbrella deviceid' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._evpn import cells
from ._fields import CELL, add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_umbrella_deviceid import (
        ShowUmbrellaDeviceidResultWithNulls,
    )


class Registration(TypedDict, total=False):
    """Registration status and assigned Umbrella ID."""

    tag: str
    status: str
    device_id: str


class ShowUmbrellaDeviceidResult(TypedDict):
    """Registration details by interface."""

    interfaces: dict[InterfaceName, Registration]


def _columns(lines: Lines, starts: list[int]) -> tuple[str, str, str, str]:
    line = lines.rows.popleft()
    if INTERFACE_NAME_RE.fullmatch(line) and len(line) >= starts[1] - 1:
        line += " " + lines.expect(r".+")[0]
    # A change in status length can push the ID away from its heading.
    full = re.fullmatch(rf"({INTERFACE_NAME})\s+({CELL})\s+(\S.*?)\s+({CELL})", line)
    if (
        full
        and full.start(2) < starts[2]
        and (full.start(4) - full.end(3) > 1 or full.start(2) < starts[1])
    ):
        return full[1], full[2], full[3], full[4]
    name, label, status, device_id = cells(line, starts)
    # A full-width interface may touch the tag without a space.
    if not INTERFACE_NAME_RE.fullmatch(name):
        name, label = line[: starts[1]], line[starts[1] : starts[2]].strip()
        if not INTERFACE_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid registration: {line}")
        status, device_id = cells(" " * starts[2] + line[starts[2] :], starts[2:])
    if any(v and not re.fullmatch(CELL, v) for v in (label, device_id)):
        raise ValueError(f"Invalid registration: {line}")
    return name, label, status, device_id


@register(OS.CISCO_IOSXE, "show umbrella deviceid")
class ShowUmbrellaDeviceidParser(
    BaseParser[ShowUmbrellaDeviceidResult, "ShowUmbrellaDeviceidResultWithNulls"]
):
    """Parser for 'show umbrella deviceid' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowUmbrellaDeviceidResult:
        """Preserve multiword response codes and pending states."""
        lines = Lines(output, "show umbrella deviceid")
        lines.expect("Device registration details")
        header = lines.expect(r"Interface Name\s+Tag\s+Status\s+Device-id")[0]
        # Queued registrations start the last two columns one space early.
        tag = header.index("Tag")
        starts = [0, tag, header.index("Status") - 1, header.index("Device-id") - 1]
        interfaces: dict[str, Registration] = {}
        while lines.rows:
            line = lines.next_line
            interface, label, status, device_id = _columns(lines, starts)
            name = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
            entry = Registration()
            if not is_placeholder(label):
                entry["tag"] = label
            if not is_placeholder(status):
                entry["status"] = status
            if not is_placeholder(device_id):
                entry["device_id"] = device_id
            add(interfaces, name, entry, line)
        if not interfaces:
            raise ValueError("Missing Umbrella registrations")
        return {"interfaces": interfaces}
