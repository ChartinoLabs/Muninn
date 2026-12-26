"""Parse IOS-XE LISP server output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import PLACEHOLDER
from ._fields import add
from ._lisp_reports import (
    AGE,
    INSTANCE,
    INSTANCE_DOC,
    IP_AF,
    NAME,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    aligned,
    expect,
    present,
    sections,
)
from ._lisp_tables import ETR_ENDPOINT, Eid, InstanceId, RouterId, SiteName
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_server import ShowLispServerResultWithNulls


class Registration(TypedDict, total=False):
    """Last registration and the Up column, including its transport marker."""

    last_register: str
    up: str
    reliable_transport: bool
    locators_down_or_unreachable: bool
    who_last_registered: str


class SiteTable(TypedDict):
    """Site registrations in one instance."""

    sites: dict[SiteName, dict[Eid, Registration]]


class ShowLispServerResult(TypedDict, total=False):
    """Instances grouped by router when wildcard output includes router IDs."""

    instances: dict[InstanceId, SiteTable]
    routers: dict[RouterId, dict[InstanceId, SiteTable]]


_ROW = re.compile(
    rf"(\S+) ({AGE}) ([^*# ]+)([*#]*) ({ETR_ENDPOINT}|{PLACEHOLDER}) (\d+) (\S+)"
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


def _join_endpoints(rows: list[str]) -> list[str]:
    """An IPv6 endpoint can push the instance and prefix to the next line."""
    pending = iter(rows)
    joined = []
    for line in pending:
        if re.search(r":\S*\.\d+$", line):
            line += " " + next(pending, "").strip()
        joined.append(line)
    return joined


def _check_prefix(iid: str, prefix: str, ip_tables: set[str], row: str) -> None:
    if "/" in prefix:
        if not re.fullmatch(rf"(?:{IP_ADDRESS}|{MAC_ADDRESS})/\d+", prefix):
            raise ValueError(f"Invalid EID prefix: {row}")
        ip_tables.add(iid)
    elif iid in ip_tables and prefix != "any-mac":
        raise ValueError(f"Unexpected EID prefix: {row}")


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
    ip_tables: set[str] = set()
    site = None
    for row in aligned(_join_endpoints(rows), header, _ROW.pattern):
        match = _ROW.fullmatch(row) or _ROW.fullmatch("- " + row)
        if not match or (iid and match[6] != iid):
            raise ValueError(f"Invalid registration: {row}")
        name, last, up, marker, endpoint, instance, prefix = match.groups()
        _check_prefix(instance, prefix, ip_tables, row)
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
    r"show lisp multihoming site-id (?P<site_id>\d+)"
    r" instance-id (?P<instance_id>\d+|\*) server",
    doc_template="show lisp multihoming site-id <site-id> "
    "instance-id <instance-id> server",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+|\*) server",
    doc_template="show lisp multihoming site-id <site-id> server",
)
@register(OS.CISCO_IOSXE, "show lisp site")
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+|all) site",
    doc_template="show lisp <lisp-id> site",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp site instance-id (?P<instance_id>\d+|\*)",
    doc_template="show lisp site instance-id <instance-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+|all) site instance-id (?P<instance_id>\d+|\*)",
    doc_template="show lisp <lisp-id> site instance-id <instance-id>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site eid-table (?P<eid_table>vlan \d+|{NAME})",
    doc_template="show lisp site eid-table <eid-table>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) site eid-table (?P<eid_table>vlan \d+|{NAME})",
    doc_template="show lisp <lisp-id> site eid-table <eid-table>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site eid-table vrf (?P<vrf>{NAME})",
    doc_template="show lisp site eid-table vrf <vrf>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+|all) site eid-table vrf (?P<vrf>{NAME})",
    doc_template="show lisp <lisp-id> site eid-table vrf <vrf>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} server",
    doc_template=f"{SCOPED_DOC} <service> server",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} server",
    doc_template=f"{TABLE_DOC} <address-family> server",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet server",
    doc_template="show lisp eid-table vlan <vlan> ethernet server",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} {IP_AF} server config-propagation",
    doc_template=f"{INSTANCE_DOC} <address-family> server config-propagation",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} server extranet-policy",
    doc_template=f"{TABLE_DOC} <address-family> server extranet-policy",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} server extranet-policy",
    doc_template=f"{SCOPED_DOC} <address-family> server extranet-policy",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} server silent-host-detection",
    doc_template=f"{TABLE_DOC} <address-family> server silent-host-detection",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} server silent-host-detection",
    doc_template=f"{SCOPED_DOC} <address-family> server silent-host-detection",
)
class ShowLispServerParser(
    BaseParser[ShowLispServerResult, "ShowLispServerResultWithNulls"]
):
    """Parse LISP server reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServerResult:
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
