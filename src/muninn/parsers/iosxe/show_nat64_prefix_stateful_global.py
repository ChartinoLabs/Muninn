"""Parser for 'show nat64 prefix stateful global' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    IPV6_PREFIX,
    MISSING,
    insert,
    match_row,
    missing,
    table_lines,
)
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_prefix_stateful_global import (
        ShowNat64PrefixStatefulGlobalResultWithNulls,
    )


class GlobalPrefix(TypedDict):
    """Prefix and interfaces printed with the same VRF."""

    prefix: str
    interfaces: NotRequired[list[str]]


class ShowNat64PrefixStatefulGlobalResult(TypedDict):
    """Global prefix validity, unscoped prefix, and VRF assignments."""

    is_valid: NotRequired[bool | str]
    prefix: NotRequired[str]
    interfaces: NotRequired[list[str]]
    vrfs: NotRequired[dict[VrfName, GlobalPrefix]]


_STATUS = re.compile(
    rf"Global Stateful Prefix:\s+is ([^,]+)(?:,\s*({IPV6_PREFIX}|{MISSING}))?"
)
_VRF_PREFIX = re.compile(rf"({IPV6_PREFIX})\s+-\s+vrf\s+(\S+)")
_INTERFACE = re.compile(rf"({INTERFACE_NAME})(?:\s+-\s+vrf\s+(\S+))?")


def _add_interface(result: ShowNat64PrefixStatefulGlobalResult, line: str) -> None:
    name, vrf = match_row(_INTERFACE, line).groups()
    if vrf:
        entry = result.get("vrfs", {}).get(vrf)
        if entry is None:
            raise ValueError(f"Missing prefix for interface VRF: {line}")
        interfaces = entry.setdefault("interfaces", [])
    else:
        interfaces = result.setdefault("interfaces", [])
    interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
    if interface in interfaces:
        raise ValueError(f"Duplicate interface: {line}")
    interfaces.append(interface)


@register(OS.CISCO_IOSXE, "show nat64 prefix stateful global")
class ShowNat64PrefixStatefulGlobalParser(
    BaseParser[
        ShowNat64PrefixStatefulGlobalResult,
        "ShowNat64PrefixStatefulGlobalResultWithNulls",
    ]
):
    """Parse 'show nat64 prefix stateful global' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64PrefixStatefulGlobalResult:
        """Read the global prefix and the interfaces using it."""
        lines = table_lines(output, "IFs Using Global Prefix", wrap_before=r"-\s+vrf\s")
        status = match_row(_STATUS, next(lines, ""))
        result = ShowNat64PrefixStatefulGlobalResult()
        if not missing(status[1]):
            result["is_valid"] = {"valid": True, "not valid": False}.get(
                status[1], status[1]
            )
        if not missing(status[2]):
            result["prefix"] = status[2]
        for line in lines:
            if match := _VRF_PREFIX.fullmatch(line):
                insert(
                    result.setdefault("vrfs", {}),
                    match[2],
                    GlobalPrefix(prefix=match[1]),
                    line,
                )
            else:
                _add_interface(result, line)
        return result
