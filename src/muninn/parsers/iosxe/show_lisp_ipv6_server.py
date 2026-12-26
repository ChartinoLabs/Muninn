"""Parse IOS-XE LISP site registration summaries."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import PLACEHOLDER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    ENDPOINT,
    INSTANCE,
    INSTANCE_DOC,
    IP_PREFIX,
    SCOPED,
    SCOPED_DOC,
    TABLE,
    TABLE_DOC,
    InstanceId,
    RouterId,
    Site,
    aligned,
    expect,
    present,
    sections,
)
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_server import (
        ShowLispIpv6ServerResultWithNulls,
    )


class Registration(TypedDict, total=False):
    """Last registration and the Up column, including its transport marker."""

    last_register: str
    up: str
    reliable_transport: bool
    locators_down_or_unreachable: bool
    who_last_registered: str


class SiteTable(TypedDict):
    """Site registrations in one instance."""

    sites: dict[Site, dict[Prefix, Registration]]


class ShowLispIpv6ServerResult(TypedDict, total=False):
    """Instances grouped by router when wildcard output includes router IDs."""

    instances: dict[InstanceId, SiteTable]
    routers: dict[RouterId, dict[InstanceId, SiteTable]]


_ROW = re.compile(
    rf"(\S+) (\S+) ([^*# ]+)([*#]*) ({ENDPOINT}|{PLACEHOLDER}) (\d+) ({IP_PREFIX})"
)


def _registration(last: str, up: str, marker: str, endpoint: str) -> Registration:
    entry = Registration()
    if present(last):
        entry["last_register"] = last
    if present(up):
        entry["up"] = up
    if "#" in marker:
        entry["reliable_transport"] = True
    if "*" in marker:
        entry["locators_down_or_unreachable"] = True
    if present(endpoint):
        entry["who_last_registered"] = endpoint
    return entry


def _read_table(rows: list[str], iid: str | None) -> dict[str, SiteTable]:
    expect(rows, "LISP Site Registration Information")
    if not rows and iid:
        return {iid: {"sites": {}}}
    if rows and rows[0].strip().startswith("*"):
        expect(rows, r"\* = Some locators are down or unreachable")
    if rows and rows[0].strip().startswith("#"):
        expect(rows, "# = Some registrations are sourced by reliable transport")
    header = rows[0] if rows else ""
    expect(rows, "Site Name Last Up Who Last Inst EID Prefix")
    expect(rows, "Register Registered ID")
    instances: dict[str, SiteTable] = {}
    site = None
    for row in aligned(rows, header, _ROW.pattern):
        match = _ROW.fullmatch(row) or _ROW.fullmatch("- " + row)
        if not match or (iid and match[6] != iid):
            raise ValueError(f"Invalid registration: {row}")
        name, last, up, marker, endpoint, instance, prefix = match.groups()
        if name != "-":
            site = name
        if not site:
            raise ValueError(f"Missing site name: {row}")
        sites = instances.setdefault(instance, {"sites": {}})["sites"]
        entry = _registration(last, up, marker, endpoint)
        add(sites.setdefault(site, {}), prefix, entry, row)
    if not instances:
        raise ValueError("Missing LISP registrations")
    return instances


@register(
    OS.CISCO_IOSXE,
    TABLE + r" ipv6 server silent-host-detection",
    doc_template=TABLE_DOC + " ipv6 server silent-host-detection",
)
@register(
    OS.CISCO_IOSXE,
    SCOPED + r" ipv6 server silent-host-detection",
    doc_template=SCOPED_DOC + " ipv6 server silent-host-detection",
)
@register(
    OS.CISCO_IOSXE,
    TABLE + r" ipv6 server extranet-policy",
    doc_template=TABLE_DOC + " ipv6 server extranet-policy",
)
@register(
    OS.CISCO_IOSXE,
    SCOPED + r" ipv6 server extranet-policy",
    doc_template=SCOPED_DOC + " ipv6 server extranet-policy",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + r" ipv6 server config-propagation",
    doc_template=INSTANCE_DOC + " ipv6 server config-propagation",
)
class ShowLispIpv6ServerParser(
    BaseParser[ShowLispIpv6ServerResult, "ShowLispIpv6ServerResultWithNulls"]
):
    """Parse LISP site registration summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6ServerResult:
        """Carry the site name down continuation rows within each table."""
        routers: dict[str, dict[str, SiteTable]] = {}
        for router, iid, rows in sections(output):
            tables = _read_table(rows, iid)
            if router is None:
                return {"instances": tables}
            for instance, entry in tables.items():
                add(
                    routers.setdefault(router, {}),
                    instance,
                    entry,
                    f"router lisp {router} instance-id {instance}",
                )
        return {"routers": routers}
