"""Parse IOS-XE LISP smr output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    Prefix,
    VrfName,
)
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_reports import (
    IP_AF,
    IP_PREFIX,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    optional_count,
    table,
    tables,
)
from ._lisp_tables import InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_smr import ShowLispSmrResultWithNulls


class SmrTable(TypedDict):
    """Reported count and producer of each prefix."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, str]


class ShowLispSmrResult(TypedDict):
    """SMR tables by router, VRF and instance."""

    routers: dict[RouterId, dict[VrfName, dict[InstanceId, SmrTable]]]


_HEADER = r"LISP SMR Table for router lisp (?P<router>\d+) \((\S+)\) IID (?P<iid>\d+)"


@register(
    OS.CISCO_IOSXE,
    rf"show lisp all instance-id (?P<instance_id>\d+|\*) service {SERVICE} smr",
    doc_template="show lisp all instance-id <instance-id> service <service> smr",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} smr",
    doc_template=f"{SCOPED_DOC} <address-family> smr",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>ethernet|named-services) smr",
    doc_template="show lisp all instance-id <instance-id> <service> smr",
)
class ShowLispSmrParser(BaseParser[ShowLispSmrResult, "ShowLispSmrResultWithNulls"]):
    """Parse LISP smr reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispSmrResult:
        """Read each producer including multiword descriptions."""
        result = ShowLispSmrResult(routers={})
        for header, rows in tables(output, _HEADER):
            count = optional_count(rows, "Entries:")
            entry = SmrTable(prefixes={})
            if count is not None:
                entry["entries"] = count
            pattern = rf"({IP_PREFIX}) (.+)"
            for row in table(rows, "Prefix Producer", count, pattern):
                match = re.fullmatch(pattern, row)
                if not match:
                    raise ValueError(f"Invalid SMR row: {row}")
                add(entry["prefixes"], match[1], match[2], row)
            vrfs = result["routers"].setdefault(header[1], {})
            add(vrfs.setdefault(header[2], {}), header[3], entry, header[0])
        return result
