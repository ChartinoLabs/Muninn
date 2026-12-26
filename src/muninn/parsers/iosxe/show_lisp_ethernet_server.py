"""Parse IOS-XE LISP ethernet server output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, is_placeholder
from muninn.parsers.iosxe._lisp_instances import (
    INSTANCE,
    LOCATOR,
    ROUTER_INSTANCE,
    VLAN,
    EidPrefix,
    InstanceId,
    RouterId,
    sections,
    table_rows,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server import (
        ShowLispEthernetServerResultWithNulls,
    )


SiteName = Annotated[str, SchemaDoc("LISP site name.")]


class Registration(TypedDict):
    """Last registration and transport indication for a site prefix."""

    last_register: NotRequired[str]
    up: NotRequired[str]
    reliable_transport: NotRequired[bool]
    locators_down_or_unreachable: NotRequired[bool]
    who_last_registered: NotRequired[str]


Sites = dict[SiteName, dict[EidPrefix, Registration]]


class ShowLispEthernetServerResult(TypedDict):
    """Registrations by router when printed, instance, site, and EID prefix."""

    routers: NotRequired[dict[RouterId, dict[InstanceId, Sites]]]
    instances: NotRequired[dict[InstanceId, Sites]]


_HEADING = [
    "LISP Site Registration Information",
    "* = Some locators are down or unreachable",
    "# = Some registrations are sourced by reliable transport",
    "Site Name Last Up Who Last Inst EID Prefix",
    "Register Registered ID",
]
_ROW = re.compile(
    rf"(\S+)\s+({CELL})\s+({CELL})\s+({CELL})\s+(\d+)\s+({MAC_ADDRESS}/\d+|any-mac)"
)


def _registration(match: re.Match[str]) -> Registration:
    entry = Registration()
    if not is_placeholder(match[2]):
        entry["last_register"] = match[2]
    state = match[3].rstrip("*#")
    if not is_placeholder(state):
        entry["up"] = state
    if "#" in match[3][len(state) :]:
        entry["reliable_transport"] = True
    if "*" in match[3][len(state) :]:
        entry["locators_down_or_unreachable"] = True
    if not is_placeholder(match[4]):
        entry["who_last_registered"] = match[4]
    return entry


def _read_sites(instances: dict[str, Sites], iid: str | None, lines: list[str]) -> None:
    if [" ".join(line.split()) for line in lines[:5]] != _HEADING:
        raise ValueError(f"Invalid site registration heading: {lines[:5]}")
    site = None
    width = lines[3].index("Last")
    for line in table_rows(lines[3], lines[5:], continuation=True):
        if len(line.split()) == 5 and " " not in line[:width]:
            line = line[:width] + " " + line[width:]
        if not (match := _ROW.fullmatch(line)):
            raise ValueError(f"Invalid site registration: {line}")
        if not is_placeholder(match[1]):
            site = match[1]
        if not site or (iid and iid != match[5]):
            raise ValueError(f"Missing site or conflicting instance: {line}")
        prefixes = instances.setdefault(match[5], {}).setdefault(site, {})
        add(prefixes, match[6], _registration(match), line)
    if not site:
        raise ValueError("Missing site registrations")


@register(
    OS.CISCO_IOSXE,
    rf"show lisp {ROUTER_INSTANCE} ethernet server",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ethernet server",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {LOCATOR} {INSTANCE} ethernet server",
    doc_template=(
        "show lisp locator-table <locator-table> instance-id"
        " <instance-id> ethernet server"
    ),
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp {VLAN} ethernet server",
    doc_template="show lisp eid-table vlan <vlan> ethernet server",
)
class ShowLispEthernetServerParser(
    BaseParser[ShowLispEthernetServerResult, "ShowLispEthernetServerResultWithNulls"]
):
    """Parse LISP ethernet server reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispEthernetServerResult:
        """Carry the site name over to continuation rows in the same table."""
        result = ShowLispEthernetServerResult()
        for router, iid, lines in sections(output, aligned=True):
            if router:
                instances = result.setdefault("routers", {}).setdefault(router, {})
            else:
                instances = result.setdefault("instances", {})
            _read_sites(instances, iid, lines)
        return result
