"""Parse IOS-XE IPv6 PIM bootstrap router elections."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, add_fields, rows
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_pim_bsr_election import (
        ShowIpv6PimBsrElectionResultWithNulls,
    )


class Election(TypedDict, total=False):
    """Elected BSR, reverse path, and local candidacy in one scope."""

    bsr_local: bool
    bsr_address: str
    uptime: str
    bsr_priority: int
    hash_mask_length: int
    rpf_neighbor: str
    rpf_interface: str
    bs_timer: str
    candidate_bsr_local: bool
    candidate_bsr_address: str
    candidate_priority: int
    candidate_hash_mask_length: int


class ShowIpv6PimBsrElectionResult(TypedDict):
    """BSR elections keyed by scope range."""

    scope_ranges: dict[Prefix, Election]


_DETAILS = (
    re.compile(r"BSR Address: (?P<bsr_address>\S+)"),
    re.compile(
        r"Uptime: (?P<uptime>\S+), BSR Priority: (?P<bsr_priority>\S+), "
        r"Hash mask length: (?P<hash_mask_length>\S+)"
    ),
    re.compile(r"RPF: (?P<rpf_neighbor>[^,]+), *(?P<rpf_interface>.*)"),
    re.compile(r"BS Timer: (?P<bs_timer>.+)"),
    re.compile(
        r"Candidate BSR address: (?P<candidate_bsr_address>\S+), "
        r"priority: (?P<candidate_priority>\S+), "
        r"hash mask length: (?P<candidate_hash_mask_length>\S+)"
    ),
)
_ROLES = {
    "This system is the Bootstrap Router (BSR)": "bsr_local",
    "This system is candidate BSR": "candidate_bsr_local",
}


def _detail(entry: dict[str, object], line: str) -> None:
    if role := _ROLES.get(line):
        if role in entry:
            raise ValueError(f"Duplicate BSR role: {line}")
        entry[role] = True
        return
    add_fields(
        entry,
        line,
        _DETAILS,
        "bsr_priority",
        "hash_mask_length",
        "candidate_priority",
        "candidate_hash_mask_length",
    )


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 pim vrf (?P<vrf>[^\s|]+) bsr election",
    doc_template="show ipv6 pim vrf <vrf> bsr election",
)
@register(OS.CISCO_IOSXE, "show ipv6 pim bsr election")
class ShowIpv6PimBsrElectionParser(
    BaseParser[ShowIpv6PimBsrElectionResult, "ShowIpv6PimBsrElectionResultWithNulls"]
):
    """Parse show ipv6 pim bsr election."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimBsrElectionResult:
        """Retain the separate elected and candidate BSR parameters."""
        scopes: dict[str, Election] = {}
        current = None
        for line in rows(output, "PIMv2 BSR information", "BSR Election Information"):
            if match := re.fullmatch(rf"Scope Range List: ({ADDRESS}/\d+)", line):
                if match[1] in scopes:
                    raise ValueError(f"Duplicate BSR scope: {line}")
                current = {}
                scopes[match[1]] = cast(Election, current)
            elif current is not None:
                _detail(current, line)
            else:
                raise ValueError(f"Unexpected election line: {line}")
        return {"scope_ranges": scopes}
