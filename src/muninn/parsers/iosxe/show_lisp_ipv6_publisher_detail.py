"""Parse IOS-XE LISP IPv6 publisher detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    PREFIX,
    SCOPE,
    InstanceId,
    LocatorAddress,
    RouterId,
    match_row,
    scoped,
    values,
)
from muninn.parsers.iosxe._lisp_publication import Locator, locators
from muninn.parsers.iosxe._routing import blocks
from muninn.registry import register
from muninn.schema import AddressFamily, Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_publisher_detail import (
        ShowLispIpv6PublisherDetailResultWithNulls,
    )


class PublishedPrefix(TypedDict):
    """Epoch, timers, and locators for a publisher's EID."""

    epoch: NotRequired[int]
    last_published: NotRequired[str]
    ttl: NotRequired[str]
    state: NotRequired[str]
    locators: NotRequired[dict[LocatorAddress, Locator]]


class PublisherTable(TypedDict):
    """Publisher status and EID table."""

    publisher_state: NotRequired[str]
    publisher_epoch: NotRequired[int]
    entries_total: NotRequired[int]
    prefixes: dict[Prefix, PublishedPrefix]


class ShowLispIpv6PublisherDetailResult(TypedDict):
    """Publisher reports by router, instance, VRF, and address family."""

    routers: dict[
        RouterId, dict[InstanceId, dict[VrfName, dict[AddressFamily, PublisherTable]]]
    ]


_HEADER = rf"LISP ETR (?P<family>\S+) Publisher Table for {SCOPE}"
_SUMMARY = (
    r"Publisher state: (?P<publisher_state>.+), "
    r"Publisher epoch (?P<publisher_epoch>\S+), "
    r"Entries total (?P<entries_total>.+)"
)
_ENTRY = re.compile(
    rf"({PREFIX}), Epoch: (?P<epoch>\S+), Last Published: (?P<last_published>\S+)"
)


def _publisher(rows: list[str]) -> PublisherTable:
    if not rows:
        raise ValueError("Missing publisher summary")
    data = values(
        match_row(_SUMMARY, rows[0]), numbers=("publisher_epoch", "entries_total")
    )
    result = cast(PublisherTable, data)
    result["prefixes"] = {}
    if len(rows) == 1 and result.get("entries_total") == 0:
        return result
    for match, body in blocks(rows[1:], _ENTRY):
        entry = cast(PublishedPrefix, values(match, numbers=("epoch",)))
        if body and body[0].startswith("TTL:"):
            timing = match_row(r"TTL: (?P<ttl>\S+), State (?P<state>.+)", body.pop(0))
            entry.update(cast(PublishedPrefix, values(timing)))
        if body:
            entry["locators"] = locators(body)
        add(result["prefixes"], match[1], entry, match[0])
    return result


@register(
    OS.CISCO_IOSXE,
    EID + r" ipv6 publisher (?P<publisher>[^|\s]+)",
    doc_template=EID_DOC + " ipv6 publisher <publisher>",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + r" ipv6 publisher (?P<publisher>[^|\s]+)",
    doc_template=INSTANCE_DOC + " ipv6 publisher <publisher>",
)
class ShowLispIpv6PublisherDetailParser(
    BaseParser[
        ShowLispIpv6PublisherDetailResult, "ShowLispIpv6PublisherDetailResultWithNulls"
    ]
):
    """Read LISP IPv6 publisher detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6PublisherDetailResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        result = ShowLispIpv6PublisherDetailResult(routers={})
        for header, rows in scoped(output, _HEADER):
            instances = result["routers"].setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            families = vrfs.setdefault(header["vrf"], {})
            add(families, header["family"], _publisher(rows), header[0])
        return result
