"""Parse IOS-XE LISP IPv4 subscription output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._lisp_eid import (
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    SCOPE,
    InstanceId,
    RouterId,
    prefix_rows,
    scoped,
    values,
)
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_subscription import (
        ShowLispIpv4SubscriptionResultWithNulls,
    )


class Subscription(TypedDict):
    """Columns reported for one EID prefix."""

    sources: NotRequired[list[str]]
    created: NotRequired[str]
    last_update: NotRequired[str]


class PrefixTable(TypedDict):
    """Entry count and IPv4 subscription rows."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, Subscription]


class ShowLispIpv4SubscriptionResult(TypedDict):
    """LISP IPv4 subscription tables."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, PrefixTable]]]


_HEADER = rf"LISP EID Subscriptions for {SCOPE}, (?P<count>.+) entries"
_COLUMNS = "Prefix Source Created Last Update"
_ROW = r"(?P<sources>.+?) (?P<created>\S+) (?P<last_update>\S+)"


@register(
    OS.CISCO_IOSXE,
    EID + " ipv4 subscription",
    doc_template=EID_DOC + " ipv4 subscription",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv4 subscription",
    doc_template=INSTANCE_DOC + " ipv4 subscription",
)
class ShowLispIpv4SubscriptionParser(
    BaseParser[
        ShowLispIpv4SubscriptionResult, "ShowLispIpv4SubscriptionResultWithNulls"
    ]
):
    """Read LISP IPv4 subscription reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4SubscriptionResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        routers: dict[str, dict[str, dict[VrfName, PrefixTable]]] = {}
        for header, rows in scoped(output, _HEADER):
            count = counter_value(header["count"], header[0])
            entry = PrefixTable(prefixes={})
            if count is not None:
                entry["entries"] = count
            for row in prefix_rows(rows, _COLUMNS, count, _ROW):
                data = cast(Subscription, values(row, lists=("sources",)))
                add(entry["prefixes"], row[1], data, row[0])
            instances = routers.setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            add(vrfs, header["vrf"], entry, header[0])
        return {"routers": routers}
