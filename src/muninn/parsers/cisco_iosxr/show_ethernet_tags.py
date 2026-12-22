"""Parse IOS-XR `show ethernet tags`."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ethernet_tags import (
        ShowEthernetTagsResultWithNulls,
    )


class Tags(TypedDict):
    """Tag matching and rewrite operations."""

    state: str
    mtu: int
    layer: str
    outer: NotRequired[str]
    inner: NotRequired[str]
    extra: NotRequired[str]
    pop: int
    push: int


class ShowEthernetTagsResult(TypedDict):
    """Tagging by interface."""

    interfaces: dict[InterfaceName, Tags]


@register(
    OS.CISCO_IOSXR,
    r"show ethernet tags(?: (?P<interface>[a-zA-Z-]+ ?\d\S*))?",
    doc_template="show ethernet tags [<interface>]",
)
class ShowEthernetTagsParser(
    BaseParser[ShowEthernetTagsResult, "ShowEthernetTagsResultWithNulls"]
):
    """Parse show ethernet tags."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VLAN})

    @classmethod
    def parse(cls, output: str) -> ShowEthernetTagsResult:
        """Extract ethernet tags data."""
        interfaces: dict[str, Tags] = {}
        header = False
        for raw in output.splitlines():
            fields = raw.split()
            if fields[:3] == ["Interface", "St", "MTU"]:
                header = True
            elif fields and INTERFACE_NAME_RE.fullmatch(fields[0]):
                name, state, mtu, layer, outer, inner, extra, pop, push = fields
                entry = Tags(
                    state=state, mtu=int(mtu), layer=layer, pop=int(pop), push=int(push)
                )
                if outer not in {"-", "N/A", "None"}:
                    entry["outer"] = outer
                if inner not in {"-", "N/A", "None"}:
                    entry["inner"] = inner
                if extra not in {"-", "N/A", "None"}:
                    entry["extra"] = extra
                name = canonical_interface_name(name, os=OS.CISCO_IOSXR)
                if name in interfaces:
                    raise ValueError(f"Duplicate Ethernet tags for {name}")
                interfaces[name] = entry
        if not interfaces and not header:
            raise ValueError("Missing Ethernet tags table")
        return {"interfaces": interfaces}
