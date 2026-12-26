"""Parse IOS-XE LISP decapsulation filter output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, blocks, is_placeholder
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._lisp_reports import IID, lines as lisp_lines
from ._lisp_tables import InstanceId, Locator
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_decapsulation_filter import (
        ShowLispDecapsulationFilterResultWithNulls,
    )


class Filter(TypedDict):
    """Reported count and sources with the origins that added them."""

    entries: NotRequired[int]
    source_rlocs: dict[Locator, list[str]]


class ShowLispDecapsulationFilterResult(TypedDict):
    """Decapsulation filters by instance and EID-table VRF."""

    instances: dict[InstanceId, dict[VrfName, Filter]]


_HEADER = (
    r"LISP decapsulation filter for EID table vrf "
    rf"(\S+) \(IID (\d+)\), ({NUMBER}) entries"
)


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {IID} decapsulation filter",
    doc_template="show lisp instance-id <instance-id> decapsulation filter",
)
class ShowLispDecapsulationFilterParser(
    BaseParser[
        ShowLispDecapsulationFilterResult, "ShowLispDecapsulationFilterResultWithNulls"
    ]
):
    """Parse LISP decapsulation filter reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispDecapsulationFilterResult:
        """Keep the printed count even when more source rows follow."""
        result = ShowLispDecapsulationFilterResult(instances={})
        for header, lines in blocks(lisp_lines(output), _HEADER):
            if not lines or lines[0].split() != ["Source", "RLOC", "Added", "by"]:
                raise ValueError(f"Invalid source RLOC heading: {lines[:1]}")
            table = Filter(source_rlocs={})
            if not is_placeholder(header[3]):
                table["entries"] = int(header[3])
            for line in lines[1:]:
                if not (row := re.fullmatch(rf"({IP_ADDRESS})(?:\s+(.+))?", line)):
                    raise ValueError(f"Invalid source RLOC: {line}")
                origins = [
                    v for v in (row[2] or "").split(", ") if not is_placeholder(v)
                ]
                add(table["source_rlocs"], row[1], origins, line)
            vrfs = result["instances"].setdefault(header[2], {})
            add(vrfs, header[1], table, header[0])
        if not result["instances"]:
            raise ValueError("Missing decapsulation filter heading")
        return result
