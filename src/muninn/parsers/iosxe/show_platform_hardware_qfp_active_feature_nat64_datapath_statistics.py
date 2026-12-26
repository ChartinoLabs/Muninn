"""Parse IOS-XE QFP NAT64 datapath statistics."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._nat64 import NUMBER, missing, numbers
from muninn.parsers.iosxe._qfp_nat import Protocol
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat64_datapath_statistics import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNat64DatapathStatisticsResultWithNulls,
    )


DropReason = Annotated[str, SchemaDoc("NAT64 drop counter name.")]


class AliasCounts(TypedDict):
    """Alias operations and failures."""

    add: NotRequired[int]
    del_count: NotRequired[int]
    add_fail: NotRequired[int]
    del_fail: NotRequired[int]


class ShowPlatformHardwareQfpActiveFeatureNat64DatapathStatisticsResult(TypedDict):
    """NAT64 counters, retaining both v6v4 translation counts in CLI order."""

    non_extended: NotRequired[int]
    statics: NotRequired[int]
    ext_binds: NotRequired[int]
    v6v4_xlated_pkts: NotRequired[list[int]]
    v4v6_xlated_pkts: NotRequired[int]
    nat46_v4v6_xlated_pkts: NotRequired[int]
    nat46_v6v4_xlated_pkts: NotRequired[int]
    generated_csum: NotRequired[dict[Protocol, int]]
    proxy_stats_ipc_retry_fail: NotRequired[int]
    alias: NotRequired[AliasCounts]
    nat64_v6tov4_pkts: NotRequired[int]
    nat64_v4tov6_pkts: NotRequired[int]
    nat64_fbd_hits: NotRequired[int]
    frag_pakts_1st: NotRequired[int]
    frag_pakts_non1st: NotRequired[int]
    drops: NotRequired[dict[DropReason, int]]


_COUNTERS = (
    re.compile(
        rf"non-extended (?P<non_extended>{NUMBER}) statics (?P<statics>{NUMBER}) "
        rf"ext_binds (?P<ext_binds>{NUMBER})"
    ),
    re.compile(
        rf"nat64_v6tov4_pkts (?P<nat64_v6tov4_pkts>{NUMBER}) "
        rf"nat64_v4tov6_pkts (?P<nat64_v4tov6_pkts>{NUMBER}) "
        rf"nat64_fbd_hits (?P<nat64_fbd_hits>{NUMBER})"
    ),
    re.compile(rf"v4v6 xlated pkts (?P<v4v6_xlated_pkts>{NUMBER})"),
    re.compile(rf"NAT46 v4v6 xlated pkts (?P<nat46_v4v6_xlated_pkts>{NUMBER})"),
    re.compile(rf"NAT46 v6v4 xlated pkts (?P<nat46_v6v4_xlated_pkts>{NUMBER})"),
    re.compile(rf"Proxy Stats ipc retry fail (?P<proxy_stats_ipc_retry_fail>{NUMBER})"),
    re.compile(rf"frag_pakts_1st (?P<frag_pakts_1st>{NUMBER})"),
    re.compile(rf"frag_pakts_non1st (?P<frag_pakts_non1st>{NUMBER})"),
)
_ALIAS = re.compile(
    rf"Alias: add (?P<add>{NUMBER}) del (?P<del_count>{NUMBER}) "
    rf"add_fail (?P<add_fail>{NUMBER}) del_fail (?P<del_fail>{NUMBER})"
)
_TRANSLATED = re.compile(rf"v6v4 xlated pkts ({NUMBER})")
_CHECKSUM = re.compile(rf"generated (\S+) csum ({NUMBER})")
_DROP = re.compile(rf"(NAT64_DROP_\S+) ({NUMBER})")


def _counters(result: dict, line: str) -> None:
    for pattern in _COUNTERS:
        if row := pattern.fullmatch(line):
            for key, count in numbers(**row.groupdict()).items():
                add(result, key, count, line)
            return
    raise ValueError(f"Invalid NAT64 statistics row: {line}")


@register(
    OS.CISCO_IOSXE,
    "show platform hardware qfp active feature nat64 datapath statistics",
)
class ShowPlatformHardwareQfpActiveFeatureNat64DatapathStatisticsParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNat64DatapathStatisticsResult,
        "ShowPlatformHardwareQfpActiveFeatureNat64DatapathStatisticsResultWithNulls",
    ]
):
    """Parse QFP NAT64 datapath statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNat64DatapathStatisticsResult:
        """Read single and grouped counters without merging repeated labels."""
        result: dict = {}
        for raw in cli_lines(output):
            line = " ".join(raw.split())
            if alias := _ALIAS.fullmatch(line):
                add(result, "alias", numbers(**alias.groupdict()), line)
            elif checksum := _CHECKSUM.fullmatch(line):
                if not missing(checksum[2]):
                    counts = result.setdefault("generated_csum", {})
                    add(counts, checksum[1], int(checksum[2]), line)
            elif drop := _DROP.fullmatch(line):
                if not missing(drop[2]):
                    add(result.setdefault("drops", {}), drop[1], int(drop[2]), line)
            elif translated := _TRANSLATED.fullmatch(line):
                if not missing(translated[1]):
                    result.setdefault("v6v4_xlated_pkts", []).append(int(translated[1]))
            else:
                _counters(result, line)
        if not result:
            raise ValueError("Missing NAT64 statistics")
        return cast(
            ShowPlatformHardwareQfpActiveFeatureNat64DatapathStatisticsResult, result
        )
