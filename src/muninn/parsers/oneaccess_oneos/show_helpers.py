"""Parse OneAccess OneOS 'show helpers' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    COUNT,
    insert,
    lines,
    port,
    present,
)
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_helpers import ShowHelpersResultWithNulls

Protocol = Annotated[str, SchemaDoc("Forwarded IP protocol.")]


class Helper(TypedDict):
    """Interface forwarding counters and destinations."""

    broadcasts_forwarded: NotRequired[int]
    helper_addresses: NotRequired[list[str]]


class ShowHelpersResult(TypedDict):
    """Forwarded ports and helper addresses by interface."""

    forward_protocols: NotRequired[dict[Protocol, list[int]]]
    interfaces: NotRequired[dict[InterfaceName, Helper]]


@register(OS.ONEACCESS_ONEOS, "show helpers")
class ShowHelpersParser(BaseParser[ShowHelpersResult, "ShowHelpersResultWithNulls"]):
    """Parse 'show helpers'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowHelpersResult:
        """Read forwarded ports and helper addresses by interface."""
        result = ShowHelpersResult()
        current: Helper | None = None
        for row in lines(output, cls.command):
            if match := re.fullmatch(rf"ip forward-protocol (\S+) ({COUNT})", row):
                if present(match[2]):
                    result.setdefault("forward_protocols", {}).setdefault(
                        match[1], []
                    ).append(int(match[2]))
            elif match := re.fullmatch(rf"(.+): ({COUNT}) broadcasts forwarded", row):
                current = Helper()
                if present(match[2]):
                    current["broadcasts_forwarded"] = int(match[2])
                insert(
                    result.setdefault("interfaces", {}), port(match[1]), current, row
                )
            elif current is not None and all(
                IPV4_ADDRESS_RE.fullmatch(ip) for ip in row.split()
            ):
                current.setdefault("helper_addresses", []).extend(row.split())
            else:
                raise ValueError(f"Invalid helper: {row}")
        return result
