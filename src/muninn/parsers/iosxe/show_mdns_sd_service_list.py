"""Parse IOS-XE show mdns-sd service-list output."""

import re
from itertools import pairwise
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._multicast import CELL, table_rows, unset
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mdns_sd_service_list import (
        ShowMdnsSdServiceListResultWithNulls,
    )


ListName = Annotated[str, SchemaDoc("Service list name.")]
ListType = Annotated[str, SchemaDoc("Service list type.")]
ServiceName = Annotated[str, SchemaDoc("Service name.")]


class Service(TypedDict, total=False):
    """Message type and optional source and location restrictions."""

    msg_type: str
    source: str
    location_filter: str


class ShowMdnsSdServiceListResult(TypedDict):
    """Service entries by list name, type, and service name."""

    service_lists: dict[ListName, dict[ListType, dict[ServiceName, Service]]]


def _service(msg_type: str, source: str, location_filter: str) -> Service:
    entry = Service()
    if not unset(msg_type):
        entry["msg_type"] = msg_type
    if not unset(source):
        entry["source"] = source
    if not unset(location_filter):
        entry["location_filter"] = location_filter
    return entry


def _cells(line: str, following: str, header: str) -> list[str]:
    # Type through Location-filter are right-aligned.
    ends = [m.end() for m in re.finditer(r"\S+", header)]
    named = len(line) - len(line.lstrip()) == header.index("Name")
    cells = re.findall(CELL, line)
    if not named:
        cells.insert(0, "")
    if len(line) < ends[1] or len(cells) > 6:
        raise ValueError(f"Invalid service list row: {line}")
    if len(cells) == 6:
        return cells

    # A full name can touch the type. Use the repeated type on the next
    # continuation row to locate the boundary without assuming its spelling.
    split = header.index("Type")
    kind = following[: ends[1]].strip()
    if kind and following.startswith(" " * split) and line[: ends[1]].endswith(kind):
        split = ends[1] - len(kind)
    bounds = [0, split, *ends[1:-1], len(line)]
    cells = [line[a:b].strip() for a, b in pairwise(bounds)]
    if any(cell and not re.fullmatch(CELL, cell) for cell in cells):
        raise ValueError(f"Invalid service list row: {line}")
    return cells


@register(OS.CISCO_IOSXE, "show mdns-sd service-list")
class ShowMdnsSdServiceListParser(
    BaseParser[ShowMdnsSdServiceListResult, "ShowMdnsSdServiceListResultWithNulls"]
):
    """Parse show mdns-sd service-list."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowMdnsSdServiceListResult:
        """Carry the printed list name through its continuation rows."""
        lines = [
            line
            for line in cli_lines(output, aligned=True)
            if not re.fullmatch(r"\s*=+", line)
        ]
        lists: dict[str, dict[str, dict[str, Service]]] = {}
        rows = table_rows(lines, "Name Type Service Msg-Type Source Location-filter")
        name = ""
        for index, line in enumerate(rows):
            following = rows[index + 1] if index + 1 < len(rows) else ""
            if (
                len(line) - len(line.lstrip()) == lines[0].index("Name")
                and len(line.split()) == 1
                and len(line) >= lines[0].index("Type") - 1
            ):
                if not following.startswith(" " * lines[0].index("Type")):
                    raise ValueError(f"Missing service row after {line}")
                name = line.strip()
                continue
            label, kind, service, msg, source, location = _cells(
                line, following, lines[0]
            )
            name = label or name
            if unset(name) or unset(kind) or unset(service):
                raise ValueError(f"Missing service list identifier: {line}")
            services = lists.setdefault(name, {}).setdefault(kind, {})
            add(services, service, _service(msg, source, location), line)
        return {"service_lists": lists}
