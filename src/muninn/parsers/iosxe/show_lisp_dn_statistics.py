"""Parse IOS-XE LISP DN statistics output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_tables import InstanceId, RouterId, lisp_lines, router_banner
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_dn_statistics import (
        ShowLispDnStatisticsResultWithNulls,
    )


Transport = Annotated[str, SchemaDoc("Map message transport protocol.")]


class Messages(TypedDict):
    """Sent and received message counts."""

    send: NotRequired[int]
    recv: NotRequired[int]


class Statistics(TypedDict):
    """Active DN counters and map messages by transport."""

    active_dn_iaf_count: NotRequired[int]
    active_dn_local_eid_map_count: NotRequired[int]
    active_dn_etr_ems_registration_link_count: NotRequired[int]
    map_register: NotRequired[dict[Transport, Messages]]
    map_notify: NotRequired[dict[Transport, Messages]]


class ShowLispDnStatisticsResult(TypedDict):
    """DN statistics with an optional router heading."""

    routers: NotRequired[dict[RouterId, dict[InstanceId, Statistics]]]
    instances: NotRequired[dict[InstanceId, Statistics]]


def _statistics(lines: Lines) -> Statistics:
    stats: Statistics = {}
    if (iaf := lines.number(r"Active DN IAF count:\s+(.+)")) is not None:
        stats["active_dn_iaf_count"] = iaf
    if (local := lines.number(r"Active DN local eid map count:\s+(.+)")) is not None:
        stats["active_dn_local_eid_map_count"] = local
    links = lines.number(r"Active DN etr ems registration link count:\s+(.+)")
    if links is not None:
        stats["active_dn_etr_ems_registration_link_count"] = links
    while row := lines.take(
        rf"(\S+) Map-(Register|Notify) \(send/recv\):\s+{NUMBER}/{NUMBER}"
    ):
        counts: Messages = {}
        if row[3]:
            counts["send"] = int(row[3])
        if row[4]:
            counts["recv"] = int(row[4])
        entries = (
            stats.setdefault("map_register", {})
            if row[2] == "Register"
            else stats.setdefault("map_notify", {})
        )
        add(entries, row[1], counts, row[0])
    return stats


@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+|\*) dn statistics",
    doc_template="show lisp instance-id <instance-id> dn statistics",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) instance-id (?P<instance_id>\d+|\*) dn "
    r"statistics",
    doc_template="show lisp <lisp-id> instance-id <instance-id> dn statistics",
)
class ShowLispDnStatisticsParser(
    BaseParser[ShowLispDnStatisticsResult, "ShowLispDnStatisticsResultWithNulls"]
):
    """Parse LISP DN statistics reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispDnStatisticsResult:
        """Read the reported LISP DN statistics."""
        lines = lisp_lines(output)
        result: ShowLispDnStatisticsResult = {}
        router = None
        while lines.rows:
            router = router_banner(lines) or router
            if router:
                instances = result.setdefault("routers", {}).setdefault(router, {})
            else:
                instances = result.setdefault("instances", {})
            row = lines.expect(r"LISP EID Statistics for instance ID (\d+)")
            add(instances, row[1], _statistics(lines), row[0])
        return result
