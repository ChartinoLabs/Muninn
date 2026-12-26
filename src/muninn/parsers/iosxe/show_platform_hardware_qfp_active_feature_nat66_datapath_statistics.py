"""Parse IOS-XE QFP NAT66 datapath statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat66_datapath_statistics import (  # noqa: E501
        ShowQfpNat66DatapathStatisticsResultWithNulls,
    )


DropReason = Annotated[str, SchemaDoc("NAT66 drop counter name.")]


class ShowQfpNat66DatapathStatisticsResult(TypedDict, total=False):
    """NAT66 translation, drop, lookup, and prefix counters."""

    in2out_xlated_pkts: int
    out2in_xlated_pkts: int
    drops: dict[DropReason, int]
    in2out_pkts: int
    out2in_pkts: int
    in2out_pkts_untrans: int
    out2in_pkts_untrans: int
    in2out_lookup_pass: int
    out2in_lookup_pass: int
    in2out_lookup_fail: int
    out2in_lookup_fail: int
    mem_alloc_fail: int
    prefix_fail: int
    total_prefix_count: int
    egress_prefix_count: int
    in2out_src_local: int
    out2in_dst_local: int
    in2out_icmp_err: int
    out2in_icmp_err: int
    in2out_frag: int
    out2in_frag: int
    out2in_nd: int
    in2out_api_xlated: int


_COUNTER = re.compile(
    r"((?:in2out|out2in) xlated pkts|(?:total|egress) prefix count|\w+)"
    rf"(?:\s+{NUMBER})?(?:\s+|$)"
)


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature nat66 datapath statistics",
)
class ShowQfpNat66DatapathStatisticsParser(
    BaseParser[
        ShowQfpNat66DatapathStatisticsResult,
        "ShowQfpNat66DatapathStatisticsResultWithNulls",
    ]
):
    """Parse QFP NAT66 datapath statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpNat66DatapathStatisticsResult:
        """Read single and paired counters, keeping each drop reason as printed."""
        counters: dict[str, str | None] = {}
        drops: dict[str, str | None] = {}
        for line in cli_lines(output):
            start = 0
            while match := _COUNTER.match(line, start):
                key = match[1].replace(" ", "_")
                if key.startswith("NAT66_DROP_"):
                    add(drops, key, match[2], line)
                elif (
                    key in ShowQfpNat66DatapathStatisticsResult.__annotations__
                    and key != "drops"
                ):
                    add(counters, key, match[2], line)
                else:
                    raise ValueError(f"Unexpected NAT66 counter: {line}")
                start = match.end()
            if start != len(line):
                raise ValueError(f"Invalid NAT66 counters: {line}")
        result = cast(
            ShowQfpNat66DatapathStatisticsResult,
            {k: int(v) for k, v in counters.items() if v},
        )
        if any(drops.values()):
            result["drops"] = {k: int(v) for k, v in drops.items() if v}
        if not result:
            raise ValueError("Missing NAT66 counters")
        return result
