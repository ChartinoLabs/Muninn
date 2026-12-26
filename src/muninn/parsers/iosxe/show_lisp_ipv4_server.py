"""Parse IOS-XE LISP IPv4 server output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_ipv4 import (
    INSTANCE,
    LOCATOR,
    TABLE,
    Instance,
    Router,
    expect,
    present,
    reports,
    table_rows,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_server import (
        ShowLispIpv4ServerResultWithNulls,
    )

SiteName = Annotated[str, SchemaDoc("LISP site name.")]


class Registration(TypedDict, total=False):
    """Last registration time, up indicator and registering endpoint."""

    last_register: str
    up: str
    locators_down_or_unreachable: bool
    reliable_transport: bool
    who_last_registered: str


class RegistrationTable(TypedDict):
    """Registrations by site and EID prefix."""

    sites: dict[SiteName, dict[Prefix, Registration]]


class ShowLispIpv4ServerResult(TypedDict, total=False):
    """Site registrations by instance, under a process when printed."""

    routers: dict[Router, dict[Instance, RegistrationTable]]
    instances: dict[Instance, RegistrationTable]


_HEADINGS = [
    "* = Some locators are down or unreachable",
    "# = Some registrations are sourced by reliable transport",
    "Site Name Last Up Who Last Inst EID Prefix",
    "Register Registered ID",
]


def _table(rows: list[str], instances: dict[str, RegistrationTable]) -> None:
    if [" ".join(line.split()) for line in rows[:4]] != _HEADINGS or len(rows) < 5:
        raise ValueError(f"Invalid registration table: {rows[:5]}")
    site = ""
    for line, (name, last, up, who, iid, prefix) in table_rows(rows[2], rows[4:]):
        site = name or site
        if not site or not iid.isdecimal() or not re.fullmatch(IPV4_PREFIX, prefix):
            raise ValueError(f"Invalid registration: {line}")
        table = instances.setdefault(iid, {"sites": {}})
        entry = Registration()
        if present(last):
            entry["last_register"] = last
        state = up.rstrip("*#")
        if present(state):
            entry["up"] = state
        if "#" in up:
            entry["reliable_transport"] = True
        if "*" in up:
            entry["locators_down_or_unreachable"] = True
        if present(who):
            entry["who_last_registered"] = who
        add(table["sites"].setdefault(site, {}), prefix, entry, line)


@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} server silent-host-detection",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 server "
    "silent-host-detection",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} server silent-host-detection",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 server silent-host-detection",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server silent-host-detection",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server "
    "silent-host-detection",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} server extranet-policy",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 server extranet-policy",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} server extranet-policy",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 server extranet-policy",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server extranet-policy",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server "
    "extranet-policy",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server config-propagation",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server "
    "config-propagation",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} server",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 server",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} server",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 server",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server",
)
class ShowLispIpv4ServerParser(
    BaseParser[ShowLispIpv4ServerResult, "ShowLispIpv4ServerResultWithNulls"]
):
    """Parse LISP IPv4 server reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4ServerResult:
        """Read each reported server section."""
        result = ShowLispIpv4ServerResult()
        for router, iid, rows in reports(output, aligned=True):
            expect("LISP Site Registration Information", rows[0])
            instances = (
                result.setdefault("routers", {}).setdefault(router, {})
                if router
                else result.setdefault("instances", {})
            )
            if iid and len(rows) == 1:
                add(instances, iid, RegistrationTable(sites={}), rows[0])
            else:
                _table(rows[1:], instances)
        return result
