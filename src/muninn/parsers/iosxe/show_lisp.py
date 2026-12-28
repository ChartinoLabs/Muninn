"""Parse IOS-XE LISP overview output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_tables import ECHO, RouterId, router_banner
from ._security import Lines, report_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp import ShowLispResultWithNulls


class Router(TypedDict):
    """LISP router configuration and advertised capabilities."""

    domain_id: NotRequired[str]
    multihoming_id: NotRequired[str]
    locator_table: NotRequired[str]
    locator_default_set: NotRequired[str]
    eid_instance_count: NotRequired[int]
    capabilities: NotRequired[list[str]]
    tcp_path_mtu_discovery: NotRequired[str]


class ShowLispResult(TypedDict):
    """LISP routers by ID."""

    routers: dict[RouterId, Router]


def _router(lines: Lines) -> Router:
    router: Router = {}
    if domain := lines.value(r"Domain ID:\s+(.+)"):
        router["domain_id"] = domain
    if multi := lines.value(r"Multihoming ID:\s+(.+)"):
        router["multihoming_id"] = multi
    if table := lines.value(r"Locator table:\s+(.+)"):
        router["locator_table"] = table
    if default := lines.value(r"Locator default-set:\s+(.+)"):
        router["locator_default_set"] = default
    if (count := lines.number(r"EID instance count:\s+(.+)")) is not None:
        router["eid_instance_count"] = count
    if capability := lines.value(r"Capability:\s+(.+)"):
        router["capabilities"] = [capability]
        while more := lines.take(r"Capability:\s+([\w-]+(?: [\w-]+)*)"):
            router["capabilities"].append(more[1])
    if mtu := lines.value(r"TCP path mtu discovery\s+(.+)"):
        router["tcp_path_mtu_discovery"] = mtu
    return router


@register(OS.CISCO_IOSXE, "show lisp all")
@register(OS.CISCO_IOSXE, "show lisp")
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+)",
    doc_template="show lisp <lisp-id>",
)
class ShowLispParser(BaseParser[ShowLispResult, "ShowLispResultWithNulls"]):
    """Parse LISP overview reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispResult:
        """Read the reported LISP overview."""
        # Only aligned continuations belong to the capability list.
        rows = report_rows(output, ECHO)
        column = None
        for index, row in enumerate(rows):
            if match := re.match(r"\s*Capability:\s+(?=\S)", row):
                column = match.end()
            elif column and len(row) - len(row.lstrip()) == column:
                rows[index] = "Capability: " + row.strip()
            else:
                column = None
        lines = Lines("\n".join(rows))
        routers: dict[str, Router] = {}
        while lines.rows:
            banner = router_banner(lines)
            row = lines.expect(r"Router-lisp ID:\s+(\d+)")
            if banner and banner != row[1]:
                raise ValueError(f"Inconsistent router: {row[0]}")
            add(routers, row[1], _router(lines), row[0])
        return {"routers": routers}
