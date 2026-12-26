"""Parse IOS-XE LISP IPv4 server subscription output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._lisp_eid import (
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    InstanceId,
    RouterId,
    prefix_rows,
    scoped,
    values,
)
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_server_subscription import (
        ShowLispIpv4ServerSubscriptionResultWithNulls,
    )


class Subscription(TypedDict):
    """Columns reported for one EID prefix."""

    registration: NotRequired[str]
    created: NotRequired[str]
    last_update: NotRequired[str]
    subscribers: NotRequired[int]


class PrefixTable(TypedDict):
    """Entry count and IPv4 server subscription rows."""

    entries: NotRequired[int]
    prefixes: dict[Prefix, Subscription]


class ShowLispIpv4ServerSubscriptionResult(TypedDict):
    """LISP IPv4 server subscription tables."""

    routers: dict[RouterId, dict[InstanceId, PrefixTable]]


_HEADER = (
    r"LISP MS EID Subscriptions for LISP (?P<router>\d+) "
    r"IID (?P<iid>\d+), (?P<count>.+) entries"
)
_COLUMNS = "Prefix Registration Created Last Update Subscribers"
_ROW = (
    r"(?P<registration>\S+) (?P<created>\S+) "
    r"(?P<last_update>\S+) (?P<subscribers>\S+)"
)


@register(
    OS.CISCO_IOSXE,
    EID + " ipv4 server subscription",
    doc_template=EID_DOC + " ipv4 server subscription",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv4 server subscription",
    doc_template=INSTANCE_DOC + " ipv4 server subscription",
)
class ShowLispIpv4ServerSubscriptionParser(
    BaseParser[
        ShowLispIpv4ServerSubscriptionResult,
        "ShowLispIpv4ServerSubscriptionResultWithNulls",
    ]
):
    """Read LISP IPv4 server subscription reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4ServerSubscriptionResult:
        """Group subscriptions by LISP router and instance ID."""
        routers: dict[str, dict[str, PrefixTable]] = {}
        for header, rows in scoped(output, _HEADER):
            count = counter_value(header["count"], header[0])
            entry = PrefixTable(prefixes={})
            if count is not None:
                entry["entries"] = count
            for row in prefix_rows(rows, _COLUMNS, count, _ROW):
                data = cast(Subscription, values(row, numbers=("subscribers",)))
                add(entry["prefixes"], row[1], data, row[0])
            instances = routers.setdefault(header["router"], {})
            add(instances, header["iid"], entry, header[0])
        return {"routers": routers}
