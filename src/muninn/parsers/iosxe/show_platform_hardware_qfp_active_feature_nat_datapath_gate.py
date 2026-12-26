"""Parse IOS-XE QFP NAT gatekeeper entries."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, cli_lines, is_placeholder
from muninn.parsers.iosxe._qfp_nat import HEX, VrfId, fields
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_gate import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathGateResultWithNulls,
    )


Index = Annotated[str, SchemaDoc("Gatekeeper entry index.")]


class GateEntry(TypedDict):
    """Source, count, and timestamp for one gatekeeper index."""

    sip: str
    cnt: NotRequired[int]
    ts: NotRequired[str]


class ShowPlatformHardwareQfpActiveFeatureNatDatapathGateResult(TypedDict):
    """Gatekeeper state and entries by VRF and index."""

    gatekeeper: NotRequired[str]
    vrfs: NotRequired[dict[VrfId, dict[Index, GateEntry]]]


_ENTRY = re.compile(
    rf"sip (?P<sip>{IPV4_ADDRESS}) vrf (?P<vrf>\d+) cnt (?P<cnt>{NUMBER}) "
    rf"ts (?P<ts>{HEX}|{PLACEHOLDER}) idx (?P<idx>\d+)"
)


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature nat datapath "
    r"(?P<direction>gatein)",
    doc_template="show platform hardware qfp active feature nat datapath <direction>",
)
class ShowPlatformHardwareQfpActiveFeatureNatDatapathGateParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathGateResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathGateResultWithNulls",
    ]
):
    """Parse QFP NAT gatekeeper entries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathGateResult:
        """Read the state even if there are no source entries."""
        result = ShowPlatformHardwareQfpActiveFeatureNatDatapathGateResult()
        for line in cli_lines(output):
            if state := re.fullmatch(r"Gatekeeper\s+(.+)", line):
                if "gatekeeper" in result:
                    raise ValueError(f"Duplicate gatekeeper state: {line}")
                if not is_placeholder(state[1]):
                    result["gatekeeper"] = state[1]
            elif row := _ENTRY.fullmatch(" ".join(line.split())):
                entries = result.setdefault("vrfs", {}).setdefault(row["vrf"], {})
                entry = cast(GateEntry, fields(row, exclude=("idx", "vrf")))
                add(entries, row["idx"], entry, line)
            else:
                raise ValueError(f"Invalid gatekeeper row: {line}")
        if not result:
            raise ValueError("No gatekeeper information")
        return result
