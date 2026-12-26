"""Parse IOS-XR show mfib platform evpn bucket location <location>."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new
from ._igp_lines import MISSING, Lines
from ._system_tables import table_row
from .show_mrib_evpn_bucket_db import BucketId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_mfib_platform_evpn_bucket_location import (
        ResultWithNulls,
    )


class Bucket(TypedDict, total=False):
    """Designated forwarder state and stale flag."""

    state: str
    stale: str


class Interface(TypedDict):
    """EVPN buckets on an ESI interface."""

    interface_handle: NotRequired[str]
    buckets: dict[BucketId, Bucket]


class Result(TypedDict):
    """Line card type and forwarding buckets by ESI interface."""

    lc_type: str
    interfaces: dict[InterfaceName, Interface]


def _bucket(line: str, interfaces: dict[str, Interface]) -> None:
    row = re.fullmatch(
        rf"({INTERFACE_NAME})\s*(0x[\da-fA-F]+|{MISSING})?\s+(\d+)(?:\s+(\S+)(?:\s+(\S+))?)?",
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
    state, stale = row[4], row[5]
    # State is right aligned in nine spaces after the bucket ID.
    if not stale and row.start(4) - row.end(3) >= 9:
        state, stale = None, state
    if populated(state):
        bucket["state"] = state
    if populated(stale):
        bucket["stale"] = stale


@register(
    OS.CISCO_IOSXR,
    r"show mfib platform evpn bucket location (?P<location>[^\s|]+)",
    doc_template="show mfib platform evpn bucket location <location>",
)
class ShowMfibPlatformEvpnBucketLocationParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show mfib platform evpn bucket location <location>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(lc_type=lines.require(r"LC Type:\s+(.+)")[1], interfaces={})
        lines.require("-+")
        lines.require(r"ESI Interface\s+Handle\s+Bucket ID\s+State\s+Stale")
        lines.require("-+")
        while lines.line and not lines.take("-+"):
            _bucket(table_row(lines, INTERFACE_NAME), result["interfaces"])
        if lines.line or not result["interfaces"]:
            raise ValueError(lines.line or "Missing MFIB buckets")
        return result
