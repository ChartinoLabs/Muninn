"""Parse IOS-XE LISP map-server registration history."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder, sparse_row
from muninn.registry import register
from muninn.tags import ParserTag

from ._lisp_reports import AF, NAME, heading, match_row, reports
from ._lisp_tables import InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_registration_history import (
        ShowLispRegistrationHistoryResultWithNulls,
    )


class Event(TypedDict):
    """One timestamped registration with its prefix qualifier."""

    timestamp: str
    protocol: NotRequired[str]
    roam: NotRequired[str]
    wlc: NotRequired[str]
    source: NotRequired[str]
    qualifier: str
    eid_prefix: str
    locator: NotRequired[str]


class History(TypedDict):
    """Events in CLI order within each reported instance."""

    timezone: str
    instances: dict[InstanceId, list[Event]]


class ShowLispRegistrationHistoryResult(TypedDict, total=False):
    """Registration history with optional router and query instance banners."""

    routers: dict[RouterId, dict[InstanceId, History]]
    history: History


_TIMESTAMP = (
    r"(\*?\w+\s+\d+\s+\d+:\d+:\d+\.\d+)\s+(\d+)"
    rf"\s+({CELL})\s+({CELL})\s+({CELL})\s+({CELL})"
)


def _event(line: str, continuation: str) -> tuple[str, Event]:
    timestamp, instance, proto, roam, wlc, source = match_row(_TIMESTAMP, line).groups()
    qualifier, prefix, locator = match_row(
        r"([+-]\*?)\s*(\S+/\d+)(?:\s+/\s+(\S+))?", continuation
    ).groups()
    event = Event(timestamp=timestamp, qualifier=qualifier, eid_prefix=prefix)
    if not is_placeholder(proto):
        event["protocol"] = proto
    if not is_placeholder(roam):
        event["roam"] = roam
    if not is_placeholder(wlc):
        event["wlc"] = wlc
    if not is_placeholder(source):
        event["source"] = source
    if locator and not is_placeholder(locator):
        event["locator"] = locator
    return instance, event


def _history(rows: list[str]) -> History:
    heading(rows, "Map-Server registration history")
    heading(rows, "Roam = Did host move to a new location?")
    heading(rows, "WLC = Did registration come from a Wireless Controller?")
    heading(
        rows,
        "Prefix qualifier: + = Register Event, - = Deregister Event, "
        "* = AR register event",
    )
    if not rows:
        raise ValueError("Missing timestamp heading")
    header = rows.pop(0)
    zone = match_row(r"Timestamp \((\S+)\)\s+Instance Proto Roam WLC Source", header)[1]
    heading(rows, "EID prefix / Locator")
    if not rows:
        raise ValueError("Missing registration history")
    history = History(timezone=zone, instances={})
    gaps = tuple(
        header.index(column) - 1 for column in ("Proto", "Roam", "WLC", "Source")
    )
    events = iter(rows)
    for line in events:
        continuation = next(events, None)
        if continuation is None:
            raise ValueError(f"Incomplete registration history: {line}")
        instance, event = _event(sparse_row(line, gaps), continuation)
        history["instances"].setdefault(instance, []).append(event)
    return history


@register(OS.CISCO_IOSXE, "show lisp server registration-history")
@register(
    OS.CISCO_IOSXE,
    rf"show lisp instance-id (?P<instance_id>\d+|\*) {AF} server registration-history",
    doc_template="show lisp instance-id <instance-id> <address-family> "
    "server registration-history",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) instance-id (?P<instance_id>\d+|\*) {AF} "
    rf"server(?: (?:address-resolution|reverse-address-resolution|(?P<eid>{NAME})))? "
    rf"registration-history",
    doc_template="show lisp <lisp-id> instance-id <instance-id> <address-family> "
    "server [address-resolution | reverse-address-resolution | <eid>] "
    "registration-history",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) instance-id (?P<instance_id>\d+|\*) {AF} "
    rf"server (?P<address_resolution>address-resolution|reverse-address-resolution) "
    rf"(?P<eid>{NAME}) registration-history",
    doc_template="show lisp <lisp-id> instance-id <instance-id> <address-family> "
    "server <address-resolution> <eid> registration-history",
)
class ShowLispRegistrationHistoryParser(
    BaseParser[
        ShowLispRegistrationHistoryResult, "ShowLispRegistrationHistoryResultWithNulls"
    ]
):
    """Parse LISP map-server registration history."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispRegistrationHistoryResult:
        """Keep the query instance separate from the instance on each event."""
        routers: dict[str, dict[str, History]] = {}
        for router, iid, rows in reports(output):
            history = _history(rows)
            if router is None:
                return {"history": history}
            if iid is None:
                raise ValueError(f"Missing query instance for router {router}")
            add(
                routers.setdefault(router, {}),
                iid,
                history,
                f"router lisp {router} instance-id {iid}",
            )
        return {"routers": routers}
