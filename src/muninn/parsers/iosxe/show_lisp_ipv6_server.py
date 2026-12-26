"""Parse IOS-XE LISP IPv6 server output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    PREFIX,
    InstanceId,
    RouterId,
    match_row,
    sections,
    values,
)
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_server import (
        ShowLispIpv6ServerResultWithNulls,
    )


SiteName = Annotated[str, SchemaDoc("LISP site name.")]


class Registration(TypedDict):
    """Registration timers, status, and markers for a site's EID."""

    last_register: NotRequired[str]
    up: NotRequired[str]
    who_last_registered: NotRequired[str]
    reliable_transport: NotRequired[bool]
    locators_down_or_unreachable: NotRequired[bool]


Sites = dict[SiteName, dict[Prefix, Registration]]


class ShowLispIpv6ServerResult(TypedDict):
    """Site registrations by instance, optionally grouped by router."""

    instances: NotRequired[dict[InstanceId, Sites]]
    routers: NotRequired[dict[RouterId, dict[InstanceId, Sites]]]


_HEADER = [
    "LISP Site Registration Information",
    "* = Some locators are down or unreachable",
    "# = Some registrations are sourced by reliable transport",
    "Site Name Last Up Who Last Inst EID Prefix",
    "Register Registered ID",
]
_REGISTRATION = (
    r"(?:(\S+) )?(?P<last_register>\S+) (?P<up>[^ *#]+)([*#]*) "
    rf"(?P<who_last_registered>\S+) (\d+) ({PREFIX})"
)


def _sites(rows: list[str], iid: str | None) -> dict[str, Sites]:
    if rows[: len(_HEADER)] != _HEADER or len(rows) == len(_HEADER):
        raise ValueError(f"Invalid LISP site table: {rows[: len(_HEADER)]}")
    instances: dict[str, Sites] = {}
    site = None
    for row in rows[len(_HEADER) :]:
        match = match_row(_REGISTRATION, row)
        site = match[1] or site
        if not site or (iid and iid != match[6]):
            raise ValueError(f"Missing site or inconsistent instance: {row}")
        entry = cast(Registration, values(match))
        if "#" in match[4]:
            entry["reliable_transport"] = True
        if "*" in match[4]:
            entry["locators_down_or_unreachable"] = True
        prefixes = instances.setdefault(match[6], {}).setdefault(site, {})
        add(prefixes, match[7], entry, row)
    return instances


@register(OS.CISCO_IOSXE, "show lisp instance-id * ipv6 server")
@register(OS.CISCO_IOSXE, EID + " ipv6 server", doc_template=EID_DOC + " ipv6 server")
@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv6 server",
    doc_template=INSTANCE_DOC + " ipv6 server",
)
class ShowLispIpv6ServerParser(
    BaseParser[ShowLispIpv6ServerResult, "ShowLispIpv6ServerResultWithNulls"]
):
    """Read LISP IPv6 server reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6ServerResult:
        """Carry site names across continuation rows within each table."""
        routers: dict[str, dict[str, Sites]] = {}
        for router, iid, rows in sections(output):
            instances = _sites(rows, iid)
            if router is None or iid is None:
                return {"instances": instances}
            add(routers.setdefault(router, {}), iid, instances[iid], rows[0])
        return {"routers": routers}
