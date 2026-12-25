"""Parser for 'show nat64 prefix stateful interfaces' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    FLAG,
    IPV6_PREFIX,
    MISSING,
    continuation,
    insert,
    match_row,
    missing,
    prefix_flags,
    table_lines,
)
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_prefix_stateful_interfaces import (
        ShowNat64PrefixStatefulInterfacesResultWithNulls,
    )


class InterfacePrefix(TypedDict):
    """NAT64 configuration for one interface."""

    nat64_enabled: NotRequired[bool | str]
    global_prefix: NotRequired[bool | str]
    prefix: NotRequired[str]


class ShowNat64PrefixStatefulInterfacesResult(TypedDict):
    """Stateful prefixes by interface."""

    interfaces: dict[InterfaceName, InterfacePrefix]


_FLAGS = re.compile(rf"({FLAG})(?:\s+({FLAG}))?(?:\s+({IPV6_PREFIX}|{MISSING}))?")


@register(
    OS.CISCO_IOSXE,
    rf"show nat64 prefix stateful interfaces prefix (?P<prefix>{IPV6_PREFIX})",
    doc_template="show nat64 prefix stateful interfaces prefix <prefix>",
)
@register(OS.CISCO_IOSXE, "show nat64 prefix stateful interfaces")
class ShowNat64PrefixStatefulInterfacesParser(
    BaseParser[
        ShowNat64PrefixStatefulInterfacesResult,
        "ShowNat64PrefixStatefulInterfacesResultWithNulls",
    ]
):
    """Parse 'show nat64 prefix stateful interfaces' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.NAT, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowNat64PrefixStatefulInterfacesResult:
        """Read stateful prefixes and flags by interface."""
        lines = table_lines(
            output, "Stateful Prefixes", "Interface", "NAT64 Enabled Global Prefix"
        )
        interfaces: dict[str, InterfacePrefix] = {}
        for line in lines:
            match_row(INTERFACE_NAME_RE, line)
            name = canonical_interface_name(line, os=OS.CISCO_IOSXE)
            row = continuation(lines, line, _FLAGS)
            enabled, global_flag, prefix = row.groups()
            entry = InterfacePrefix(
                **prefix_flags(row, nat64_enabled=enabled, global_prefix=global_flag)
            )
            if not missing(prefix):
                entry["prefix"] = prefix
            insert(interfaces, name, entry, line)
        if not interfaces:
            raise ValueError("No NAT64 interface prefixes found")
        return ShowNat64PrefixStatefulInterfacesResult(interfaces=interfaces)
