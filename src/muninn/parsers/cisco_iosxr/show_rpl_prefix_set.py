"""Parse IOS-XR show rpl prefix-set."""

import re
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rpl_prefix_set import PrefixSetsWithNulls

PrefixSetName = Annotated[str, SchemaDoc("Prefix set name.")]


class PrefixSets(TypedDict):
    """Ordered prefix expressions by set name."""

    prefix_sets: dict[PrefixSetName, list[str]]


_PREFIX = re.compile(r"[\da-fA-F:.]+(?:/\d+)?(?:\s+(?:ge|le|eq)\s+\d+)*,?")


@register(
    OS.CISCO_IOSXR,
    r"show rpl prefix-set(?: (?P<name>\S+))?",
    doc_template="show rpl prefix-set [<name>]",
)
class ShowRplPrefixSetParser(BaseParser[PrefixSets, "PrefixSetsWithNulls"]):
    """Parse show rpl prefix-set."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> PrefixSets:
        """Read IOS-XR rpl prefix-set output."""
        sets: dict[str, list[str]] = {}
        current = None
        listing = False
        output = re.sub(r"(?<=\d)[ \t]*\r?\n[ \t]+(?=(?:ge|le|eq)\s)", " ", output)
        for raw in output.splitlines():
            line = raw.strip()
            if line == "Listing for all Prefix Set objects":
                listing = True
            elif line.startswith("prefix-set "):
                name = line.removeprefix("prefix-set ").strip()
                if current is not None or name in sets:
                    raise ValueError(f"Unclosed or duplicate prefix set: {name}")
                current = sets[name] = []
            elif line == "end-set":
                current = None
            elif (
                current is not None
                and re.match(r"(?:\d+\.|[\da-fA-F]*:[\da-fA-F:])", line)
                and "%" not in line
            ):
                if not _PREFIX.fullmatch(line):
                    raise ValueError(f"Malformed prefix expression: {line}")
                ip_interface(line.split()[0].removesuffix(","))
                current.append(line.removesuffix(","))
        if current is not None or not (sets or listing):
            raise ValueError("Missing or incomplete prefix set")
        return {"prefix_sets": sets}
