"""Parse IOS-XE LISP SMR output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_tables import InstanceId, RouterId, reports
from ._security import IP_ADDRESS, NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_smr import ShowLispSmrResultWithNulls


class SmrTable(TypedDict):
    """Reported count and producer of each prefix."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, str]


class ShowLispSmrResult(TypedDict):
    """SMR tables by router, VRF and instance."""

    routers: dict[RouterId, dict[VrfName, dict[InstanceId, SmrTable]]]


@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>[^\s|]+) smr",
    doc_template="show lisp all instance-id <instance-id> <service> smr",
)
class ShowLispSmrParser(BaseParser[ShowLispSmrResult, "ShowLispSmrResultWithNulls"]):
    """Parse LISP SMR reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSmrResult:
        """Read the reported LISP SMR."""
        result: ShowLispSmrResult = {"routers": {}}
        for router, banner, lines in reports(output):
            row = lines.expect(
                rf"LISP SMR Table for router lisp {router} \((\S+)\) IID (\d+)"
            )
            if banner and banner != row[2]:
                raise ValueError(f"Inconsistent IID: {row[0]}")
            table: SmrTable = {"prefixes": {}}
            if count := lines.expect(rf"Entries: {NUMBER}")[1]:
                table["entries"] = int(count)
            header = lines.expect(r"Prefix\s+Producer")[0]
            while lines.rows:
                if (
                    len(lines.next_line) >= header.index("Producer")
                    and re.fullmatch(rf"{IP_ADDRESS}/\d+", lines.next_line)
                    and len(lines.rows) > 1
                ):
                    address = lines.rows.popleft()
                    lines.rows[0] = address + " " + lines.next_line
                prefix = lines.expect(rf"({IP_ADDRESS}/\d+)\s+(.+)")
                add(table["prefixes"], prefix[1], prefix[2], prefix[0])
            instances = result["routers"].setdefault(router, {}).setdefault(row[1], {})
            add(instances, row[2], table, row[0])
        return result
