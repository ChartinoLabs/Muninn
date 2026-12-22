"""Parse IOS-XR show isis [instance <instance>] segment-routing srv6 locators."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_segment_routing_srv6_locators import (
        ResultWithNulls,
    )

InstanceId = Annotated[str, SchemaDoc("IS-IS instance name or number.")]
LocatorName = Annotated[str, SchemaDoc("SRv6 locator name.")]


class Locator(TypedDict):
    """One SRv6 locator."""

    id: int
    algorithm: int
    prefix: str
    status: str


class Result(TypedDict):
    """Locators by instance and name."""

    instances: dict[InstanceId, dict[LocatorName, Locator]]


@register(
    OS.CISCO_IOSXR,
    r"show isis(?: instance (?P<instance>\S+))? segment-routing srv6 locators",
    doc_template="show isis [instance <instance>] segment-routing srv6 locators",
)
class ShowIsisSegmentRoutingSrv6LocatorsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show isis [instance <instance>] segment-routing srv6 locators."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.ISIS}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        instances: dict[str, dict[str, Locator]] = {}
        locators = None
        for line in map(str.strip, output.splitlines()):
            if m := re.fullmatch(r"IS-IS (\S+) SRv6 Locators", line):
                locators = instances.setdefault(m[1], {})
            elif locators is not None and re.match(
                r"\S+(?: \S+)*?\s+(?:\d+\s+\d+\s+|\S+\s+\S+\s+[\da-fA-F:]+/)", line
            ):
                name, identifier, algo, prefix, status = line.rsplit(maxsplit=4)
                if (
                    name in locators
                    or re.search(r"\s{2,}", name)
                    or not re.fullmatch(r"[\da-fA-F:]+/\d+", prefix)
                ):
                    raise ValueError(line)
                locators[name] = Locator(
                    id=int(identifier),
                    algorithm=int(algo),
                    prefix=prefix,
                    status=status,
                )
        if not instances:
            raise ValueError("Missing SRv6 locator header")
        return {"instances": instances}
