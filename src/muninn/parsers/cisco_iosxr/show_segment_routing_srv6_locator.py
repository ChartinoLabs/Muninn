"""Parse IOS-XR show segment-routing srv6 locator."""

import re
from ipaddress import IPv6Interface
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_segment_routing_srv6_locator import (
        ShowSegmentRoutingSrv6LocatorResultWithNulls,
    )

LocatorName = Annotated[str, SchemaDoc("SRv6 locator name.")]


class Locator(TypedDict):
    """SRv6 locator attributes."""

    id: int
    algorithm: int
    prefix: str
    status: str
    flags: NotRequired[str]


@register(
    OS.CISCO_IOSXR,
    r"show segment-routing srv6 locator(?: (?P<name>\S+))?",
    doc_template="show segment-routing srv6 locator [<name>]",
)
class ShowSegmentRoutingSrv6LocatorParser(
    BaseParser[
        dict[LocatorName, Locator], "ShowSegmentRoutingSrv6LocatorResultWithNulls"
    ]
):
    """Parse segment-routing srv6 locator output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> dict[LocatorName, Locator]:
        """Return structured segment-routing srv6 locator data."""
        result: dict[str, Locator] = {}
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line.split() == ["Name", "ID", "Algo", "Prefix", "Status", "Flags"]:
                header = True
            elif header and (
                re.match(r"\S+\s+\d+\s+\d+(?:\s|$)", line)
                or re.search(r"\s[\da-fA-F:]+:[\da-fA-F:]*/\d+", line)
            ):
                name, identifier, algo, prefix, status, flags = line.split()
                if name in result or "/" not in prefix:
                    raise ValueError("Invalid or duplicate locator")
                IPv6Interface(prefix)
                entry = Locator(
                    id=int(identifier),
                    algorithm=int(algo),
                    prefix=prefix,
                    status=status,
                )
                if flags.lower() not in {"-", "n/a", "none"}:
                    entry["flags"] = flags
                result[name] = entry
        if not header:
            raise ValueError("Missing SRv6 locator table")
        return result
