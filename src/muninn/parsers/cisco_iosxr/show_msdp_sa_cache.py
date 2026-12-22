"""Parse IOS-XR `show msdp sa-cache`."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._multicast import ADDRESS, blocks, present, unfold
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_msdp_sa_cache import ResultWithNulls

RpAddress = Annotated[str, SchemaDoc("Rendezvous point's IP address.")]
GroupAddress = Annotated[str, SchemaDoc("Multicast group address.")]
SourceAddress = Annotated[str, SchemaDoc("Source IP address.")]


class Advertisement(TypedDict):
    """Cached active source."""

    mbgp_as: str
    age: str
    expiration: str
    learned_from: NotRequired[str]
    rpf_peer: NotRequired[str]
    sas_received: NotRequired[int]
    encapsulated_data_received: NotRequired[int]
    group_flags: NotRequired[list[str]]
    source_flags: NotRequired[list[str]]


class Source(TypedDict):
    """Independent advertisements for the same source and group."""

    rps: dict[RpAddress, Advertisement]


class Result(TypedDict):
    """Cache by group and source."""

    groups: dict[GroupAddress, dict[SourceAddress, Source]]


_HEADER = (
    rf"\(({ADDRESS}),\s*({ADDRESS})\), RP ({ADDRESS}), "
    r"MBGP/AS (\S+), ([^/\s]+)/(\S+)"
)


def _details(entry: Advertisement, lines: list[str]) -> None:
    for line in lines:
        if line.startswith("Learned from peer "):
            learned, rpf = line.removeprefix("Learned from peer ").split(", RPF peer ")
            if present(learned):
                entry["learned_from"] = learned
            if present(rpf):
                entry["rpf_peer"] = rpf
        elif line.startswith("SAs recvd "):
            sas, data = line.removeprefix("SAs recvd ").split(
                ", Encapsulated data received: "
            )
            entry["sas_received"] = int(sas)
            entry["encapsulated_data_received"] = int(data)
        elif line.startswith(("grp flags:", "src flags:")):
            for part in re.split(r",\s*(?=src flags:)", line):
                label, _, value = part.partition(":")
                flags = [flag.strip() for flag in value.split(",") if present(flag)]
                if flags and label == "grp flags":
                    entry.setdefault("group_flags", []).extend(flags)
                elif flags:
                    entry.setdefault("source_flags", []).extend(flags)


@register(
    OS.CISCO_IOSXR,
    rf"show msdp(?: vrf (?P<vrf_name>\S+))? sa-cache(?: (?P<address>{ADDRESS}))?",
    doc_template="show msdp [vrf <vrf-name>] sa-cache [<address>]",
)
class ShowMsdpSaCacheParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show msdp sa-cache."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract msdp sa-cache data."""
        groups: dict[str, dict[str, Source]] = {}
        allow_empty = "Cache Entry:" in output
        rows = unfold(
            output, r"^(?:grp|src) flags:", r"[A-Z][\w-]*(?:,\s*[A-Z][\w-]*)*,?"
        )
        for match, lines in blocks(rows, _HEADER, r"\(\S+?,", allow_empty=allow_empty):
            sources = groups.setdefault(match[2], {})
            entry: Advertisement = {
                "mbgp_as": match[4],
                "age": match[5],
                "expiration": match[6],
            }
            _details(entry, lines)
            rps = sources.setdefault(match[1], {"rps": {}})["rps"]
            if match[3] in rps:
                raise ValueError("Repeated SA for RP")
            rps[match[3]] = entry
        return {"groups": groups}
