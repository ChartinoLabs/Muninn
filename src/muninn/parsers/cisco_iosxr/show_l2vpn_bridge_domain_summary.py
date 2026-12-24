"""Parse IOS-XR 'show l2vpn bridge-domain summary'."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2vpn_bridge_domain_summary import (
        SummaryWithNulls,
    )


class Counts(TypedDict):
    """Attachment circuit, pseudowire or VNI totals."""

    total: int
    up: int
    down: int
    standby: NotRequired[int]
    partially_programmed: NotRequired[int]
    other_state: NotRequired[int]
    unresolved: NotRequired[int]


class Summary(TypedDict):
    """Bridge-domain state and member counts."""

    groups: NotRequired[int]
    vlan_switches: NotRequired[int]
    bridge_domains: NotRequired[int]
    up: NotRequired[int]
    shutdown: NotRequired[int]
    partially_programmed: NotRequired[int]
    default: NotRequired[int]
    pbb_edge: NotRequired[int]
    pbb_core: NotRequired[int]
    acs: NotRequired[Counts]
    pws: NotRequired[Counts]
    p2mp_pws: NotRequired[Counts]
    vnis: NotRequired[Counts]


_COUNT_RE = re.compile(r"([A-Za-z][\w -]*?):\s*(\d+)(?:,\s*|\s+|$)")
_MEMBERS = {"acs", "pws", "p2mp_pws", "vnis"}
_TOTALS = Summary.__annotations__.keys() - _MEMBERS


def _read_counts(line: str) -> dict[str, int]:
    """Read every `name: number` pair of a line, which must hold nothing else."""
    if _COUNT_RE.sub("", line):
        msg = f"Unreadable bridge-domain counts: {line}"
        raise ValueError(msg)
    return {
        re.sub(r"[ -]", "_", name.lower().removeprefix("number of ")): int(value)
        for name, value in _COUNT_RE.findall(line)
    }


@register(OS.CISCO_IOSXR, "show l2vpn bridge-domain summary")
class ShowL2vpnBridgeDomainSummaryParser(BaseParser[Summary, "SummaryWithNulls"]):
    """Parse l2vpn bridge-domain summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Summary:
        """Extract l2vpn bridge-domain summary data."""
        result: dict[str, int | dict[str, int]] = {}
        # The CLI can wrap a line after the hyphen of "Partially-programmed".
        for line in re.sub(r"-[ \t]*\n\s*", "-", output).splitlines():
            if not re.match(r"\s*(?:Number of|Default:)", line):
                continue
            counts = _read_counts(line.strip())
            kind = next(iter(counts), "")
            if kind in _MEMBERS:
                result[kind] = {
                    "total" if name == kind else name: count
                    for name, count in counts.items()
                }
            else:
                result.update(counts)
            unknown = (
                counts.keys() - {kind} - Counts.__annotations__.keys()
                if kind in _MEMBERS
                else counts.keys() - _TOTALS
            )
            if unknown:
                msg = f"Unknown bridge-domain counts: {line.strip()}"
                raise ValueError(msg)
        if not result:
            msg = "Missing bridge-domain counts"
            raise ValueError(msg)
        return cast(Summary, result)
