"""IPv4 and IPv6 prefix lists on IOS and IOS-XE."""

import re
from ipaddress import IPv6Network
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ios.show_ip_prefix_list import ShowIpPrefixListResultWithNulls

PrefixListName = Annotated[str, SchemaDoc("Prefix list name.")]


class PrefixEntry(TypedDict):
    """Schema for a single prefix-list entry."""

    seq: int
    action: str
    network: str
    ge: NotRequired[int]
    le: NotRequired[int]


class PrefixListInfo(TypedDict):
    """Schema for a single prefix-list."""

    count: int
    entries: dict[SequenceNumber, PrefixEntry]


class ShowIpPrefixListResult(TypedDict):
    """Schema for 'show ip prefix-list' parsed output."""

    prefix_lists: dict[PrefixListName, PrefixListInfo]


@register(OS.CISCO_IOS, "show ip prefix-list")
@register(OS.CISCO_IOSXE, "show ipv6 prefix-list")
@register(OS.CISCO_IOSXE, "show ip prefix-list")
class ShowIpPrefixListParser(
    BaseParser[ShowIpPrefixListResult, "ShowIpPrefixListResultWithNulls"]
):
    """Parse IPv4 and IPv6 prefix lists.

    Example output:
        ip prefix-list OSPF_Redist: 2 entries
           seq 5 deny 10.0.0.0/24
           seq 10 permit 0.0.0.0/0 le 32
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    _HEADER_PATTERN = re.compile(
        r"^(?P<family>ip|ipv6)\s+prefix-list\s+(?P<name>\S+):\s+(?P<count>\d+)\s+entr",
    )

    _ENTRY_PATTERN = re.compile(
        r"^\s*seq\s+(?P<seq>\d+)\s+(?P<action>\S+)\s+"
        r"(?P<network>\S+)"
        rf"(?:\s+ge\s+(?P<ge>{NUMBER}))?"
        rf"(?:\s+le\s+(?P<le>{NUMBER}))?",
    )

    @classmethod
    def _add_entry(cls, info: PrefixListInfo, line: str, family: str) -> None:
        entry_match = cls._ENTRY_PATTERN.match(line)
        # The released IPv4 summary tolerates trailing annotations and
        # ignores lines outside its permit/deny grammar.
        if family == "ip" and (
            not entry_match or entry_match["action"] not in {"permit", "deny"}
        ):
            return
        if not entry_match:
            raise ValueError(f"Invalid prefix-list entry: {line}")
        if family == "ipv6":
            network = entry_match["network"]
            if "/" not in network or line[entry_match.end() :].strip():
                raise ValueError(f"Invalid prefix-list entry: {line}")
            try:
                IPv6Network(network, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid IPv6 prefix: {line}") from exc
        seq = int(entry_match.group("seq"))
        entry: PrefixEntry = {
            "seq": seq,
            "action": entry_match.group("action"),
            "network": entry_match.group("network"),
        }

        if entry_match["ge"] and entry_match["ge"].isdecimal():
            entry["ge"] = int(entry_match.group("ge"))
        if entry_match["le"] and entry_match["le"].isdecimal():
            entry["le"] = int(entry_match.group("le"))

        entries = info["entries"]
        if family == "ipv6" and str(seq) in entries:
            raise ValueError(f"Duplicate prefix-list sequence: {line}")
        entries[str(seq)] = entry

    @classmethod
    def parse(cls, output: str) -> ShowIpPrefixListResult:
        """Parse the prefix-list summary.

        Args:
            output: Raw prefix-list CLI output.

        Returns:
            Parsed prefix-list data keyed by list name.

        Raises:
            ValueError: If no prefix-list data found in output.
        """
        prefix_lists: dict[str, PrefixListInfo] = {}
        current: re.Match[str] | None = None

        output = re.sub(
            r"(?m)^(ipv6 prefix-list \S+:)\s*\n\s*(?=\d+ entr)", r"\1 ", output
        )
        for line in output.splitlines():
            if not line.strip():
                continue

            header_match = cls._HEADER_PATTERN.match(line)
            if header_match:
                current_name = header_match.group("name")
                current = header_match
                if current["family"] == "ipv6" and current_name in prefix_lists:
                    raise ValueError(f"Duplicate prefix list: {line}")
                count = int(header_match.group("count"))
                prefix_lists[current_name] = PrefixListInfo(
                    count=count,
                    entries={},
                )
                continue

            if re.match(r"^ipv6\s+prefix-list\s+\S+:", line):
                raise ValueError(f"Invalid prefix list: {line}")
            if current and re.match(r"^\s*seq\b", line):
                cls._add_entry(prefix_lists[current["name"]], line, current["family"])

        if not prefix_lists:
            msg = "No prefix-list data found in output"
            raise ValueError(msg)

        return ShowIpPrefixListResult(prefix_lists=prefix_lists)
