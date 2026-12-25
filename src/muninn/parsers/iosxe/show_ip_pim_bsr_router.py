"""Parse IOS-XE show ip pim bsr-router."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._multicast import content_lines, read_fields
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_bsr_router import (
        ShowIpPimBsrRouterResultWithNulls,
    )

RpAddress = Annotated[str, SchemaDoc("Candidate RP address.")]


class CandidateRp(TypedDict):
    """Candidate rendezvous point and advertisement parameters."""

    interface: str
    holdtime_seconds: NotRequired[int]
    advertisement_interval_seconds: NotRequired[int]
    next_advertisement: NotRequired[str]
    priority: NotRequired[int]


class ShowIpPimBsrRouterResult(TypedDict):
    """Bootstrap router information and local candidacies."""

    protocol: str
    bsr_address: NotRequired[str]
    uptime: NotRequired[str]
    bsr_priority: NotRequired[int]
    hash_mask_length: NotRequired[int]
    expires: NotRequired[str]
    next_bootstrap_message: NotRequired[str]
    candidate_bsr: NotRequired[bool]
    candidate_bsr_address: NotRequired[str]
    candidate_bsr_priority: NotRequired[int]
    candidate_bsr_hash_mask_length: NotRequired[int]
    candidate_rps: NotRequired[dict[RpAddress, CandidateRp]]


_BSR = (
    r"(?P<protocol>\S+) Bootstrap information",
    r"BSR address: +(?P<bsr_address>\S+)(?: \(\?\))?",
    r"Uptime: +(?P<uptime>\S+), BSR Priority: (?P<bsr_priority>\S+), "
    r"Hash mask length: (?P<hash_mask_length>\S+)",
    r"Expires: +(?P<expires>.+)",
    r"Next bootstrap message in (?P<next_bootstrap_message>.+)",
    r"Candidate BSR address: (?P<candidate_bsr_address>\S+), "
    r"priority: (?P<candidate_bsr_priority>\S+), "
    r"hash mask length: (?P<candidate_bsr_hash_mask_length>\S+)",
)
_RP = (
    r"Holdtime (?P<holdtime_seconds>\S+) seconds",
    r"Advertisement interval (?P<advertisement_interval_seconds>\S+) seconds",
    r"Next advertisement in (?P<next_advertisement>.+)",
    r"Candidate RP priority *: (?P<priority>\S+)",
)
_NUMERIC = {
    "bsr_priority",
    "hash_mask_length",
    "candidate_bsr_priority",
    "candidate_bsr_hash_mask_length",
    "holdtime_seconds",
    "advertisement_interval_seconds",
    "priority",
}


@register(
    OS.CISCO_IOSXE,
    r"show ip pim vrf (?P<vrf>[^\s|]+) bsr-router",
    doc_template="show ip pim vrf <vrf> bsr-router",
)
@register(OS.CISCO_IOSXE, "show ip pim bsr-router")
class ShowIpPimBsrRouterParser(
    BaseParser[ShowIpPimBsrRouterResult, "ShowIpPimBsrRouterResultWithNulls"]
):
    """Parse bootstrap information and candidate announcements."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimBsrRouterResult:
        """Read bootstrap and candidate RP fields in CLI order."""
        fields: dict[str, object] = {}
        candidates: dict[str, dict[str, object]] = {}
        rp: dict[str, object] | None = None
        for line in content_lines(output):
            if match := re.fullmatch(
                rf"Candidate RP: ({IPV4_ADDRESS})\(({INTERFACE_NAME})\)", line
            ):
                if match[1] in candidates:
                    raise ValueError(f"Duplicate candidate RP: {line}")
                rp = {
                    "interface": canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
                }
                candidates[match[1]] = rp
            elif line == "This system is a candidate BSR":
                if "candidate_bsr" in fields:
                    raise ValueError(f"Duplicate BSR candidacy: {line}")
                rp = None
                fields["candidate_bsr"] = True
            elif rp is not None:
                read_fields(rp, line, _RP, _NUMERIC)
            else:
                read_fields(fields, line, _BSR, _NUMERIC)
        if candidates:
            fields["candidate_rps"] = candidates
        if "protocol" not in fields or len(fields) == 1:
            raise ValueError("Missing PIM bootstrap information")
        return cast(ShowIpPimBsrRouterResult, fields)
