"""Parse IOS-XE IPv6 PIM candidate RP advertisements."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import ADDRESS, add_fields, fields, rows
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_pim_bsr_candidate_rp import (
        ShowIpv6PimBsrCandidateRpResultWithNulls,
    )

CandidateAddress = Annotated[str, SchemaDoc("Candidate RP IPv6 address.")]


class CandidateRp(TypedDict, total=False):
    """PIM mode, priority, and advertisement timers for one candidate."""

    mode: str
    priority: int
    holdtime: int | str
    advertisement_interval_seconds: int
    next_advertisement: str


class ShowIpv6PimBsrCandidateRpResult(TypedDict):
    """Candidate rendezvous points by address."""

    candidate_rps: dict[CandidateAddress, CandidateRp]


_CANDIDATE = re.compile(rf"Candidate RP: ({ADDRESS}) (?P<mode>\S+)")
_DETAILS = (
    re.compile(r"Priority (?P<priority>\S+), Holdtime (?P<holdtime>\S+)"),
    re.compile(
        r"Advertisement interval (?P<advertisement_interval_seconds>\S+) seconds"
    ),
    re.compile(r"Next advertisement in (?P<next_advertisement>.+)"),
)


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 pim vrf (?P<vrf>[^\s|]+) bsr candidate-rp",
    doc_template="show ipv6 pim vrf <vrf> bsr candidate-rp",
)
@register(OS.CISCO_IOSXE, "show ipv6 pim bsr candidate-rp")
class ShowIpv6PimBsrCandidateRpParser(
    BaseParser[
        ShowIpv6PimBsrCandidateRpResult, "ShowIpv6PimBsrCandidateRpResultWithNulls"
    ]
):
    """Parse show ipv6 pim bsr candidate-rp."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimBsrCandidateRpResult:
        """Read the advertised parameters under each candidate RP."""
        candidates: dict[str, CandidateRp] = {}
        current = None
        for line in rows(output, "PIMv2 C-RP information"):
            if match := _CANDIDATE.fullmatch(line):
                if match[1] in candidates:
                    raise ValueError(f"Duplicate candidate RP: {line}")
                current = fields(match)
                candidates[match[1]] = cast(CandidateRp, current)
            elif current is not None:
                add_fields(
                    current,
                    line,
                    _DETAILS,
                    "priority",
                    "advertisement_interval_seconds",
                )
            else:
                raise ValueError(f"Unexpected candidate RP line: {line}")
        return {"candidate_rps": candidates}
