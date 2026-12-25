"""Parse IOS-XR show mrib evpn bucket-db."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new
from ._igp_lines import MISSING, Lines
from ._system_tables import columns, table_row

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mrib_evpn_bucket_db import ResultWithNulls


BucketId = Annotated[str, SchemaDoc("EVPN bucket ID.")]


class Bucket(TypedDict, total=False):
    """Forwarding and deletion state of an EVPN bucket."""

    state: str
    uptime: str
    delete_in_progress: str


class Interface(TypedDict):
    """EVPN buckets on one multicast interface."""

    interface_handle: NotRequired[str]
    buckets: dict[BucketId, Bucket]


class Result(TypedDict):
    """Bucket database by canonical interface name."""

    interfaces: dict[InterfaceName, Interface]


def _bucket(line: str, header: str, interfaces: dict[str, Interface]) -> None:
    # A full-width name can touch the hexadecimal handle.
    row = re.fullmatch(
        rf"({INTERFACE_NAME})(?:\s*(0x[\da-fA-F]+|{MISSING}))?\s+(\d+)((?:\s+.*)?)",
        line,
    )
    if not row:
        raise ValueError(line)
    name = canonical_interface_name(row[1], os=OS.CISCO_IOSXR)
    interface = interfaces.setdefault(name, Interface(buckets={}))
    if populated(row[2]) and interface.setdefault("interface_handle", row[2]) != row[2]:
        raise ValueError(line)
    check_new(interface["buckets"], row[3], line)
    bucket = interface["buckets"][row[3]] = Bucket()
    cells = row[4].split()
    if len(cells) != 3:
        # Use the headings for sparse rows so uptime and delete never shift left.
        start = header.index("State")
        if line[row.end(3) : start].strip() or row.end(3) > start:
            raise ValueError(line)
        cells = columns(
            line[start:], header.index("Uptime") - start, header.index("Delete") - start
        )
        if [cell for cell in cells if cell] != row[4].split():
            raise ValueError(line)
    state, uptime, delete = cells
    if populated(state):
        bucket["state"] = state
    if populated(uptime):
        bucket["uptime"] = uptime
    if populated(delete):
        bucket["delete_in_progress"] = delete


@register(OS.CISCO_IOSXR, "show mrib evpn bucket-db")
class ShowMribEvpnBucketDbParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show mrib evpn bucket-db output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("EVPN Bucket Database")
        lines.require("-+")
        header = lines.require(
            r"IFName\s+IFHandle\s+BucketID\s+State\s+Uptime\s+Delete In Progress"
        )
        result = Result(interfaces={})
        while lines.line:
            _bucket(table_row(lines, INTERFACE_NAME), header[0], result["interfaces"])
        if not result["interfaces"]:
            raise ValueError("Missing EVPN buckets")
        return result
