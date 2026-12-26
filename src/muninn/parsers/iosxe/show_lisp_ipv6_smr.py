"""Parse IOS-XE LISP IPv6 SMR tables."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    IP_PREFIX,
    SCOPED,
    SCOPED_DOC,
    InstanceId,
    RouterId,
    optional_count,
    present,
    table,
    tables,
)
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_smr import ShowLispIpv6SmrResultWithNulls


class SmrEntry(TypedDict, total=False):
    """Producer of one EID prefix."""

    producer: str


class SmrTable(TypedDict):
    """SMR producers keyed by EID prefix."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, SmrEntry]


class ShowLispIpv6SmrResult(TypedDict):
    """SMR tables by router, VRF, and instance."""

    routers: dict[RouterId, dict[VrfName, dict[InstanceId, SmrTable]]]


_HEADER = r"LISP SMR Table for router lisp (?P<router>\d+) \((\S+)\) IID (?P<iid>\d+)"


@register(
    OS.CISCO_IOSXE,
    SCOPED + r" ipv6 smr",
    doc_template=SCOPED_DOC + " ipv6 smr",
)
class ShowLispIpv6SmrParser(
    BaseParser[ShowLispIpv6SmrResult, "ShowLispIpv6SmrResultWithNulls"]
):
    """Parse LISP IPv6 SMR tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6SmrResult:
        """Read each producer including multiword descriptions."""
        result = ShowLispIpv6SmrResult(routers={})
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
                prefix = SmrEntry()
                if present(match[2]):
                    prefix["producer"] = match[2]
                add(entry["prefixes"], match[1], prefix, row)
            vrfs = result["routers"].setdefault(header[1], {})
            add(vrfs.setdefault(header[2], {}), header[3], entry, header[0])
        return result
