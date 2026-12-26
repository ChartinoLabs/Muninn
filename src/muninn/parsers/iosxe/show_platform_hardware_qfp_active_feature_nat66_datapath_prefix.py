"""Parse IOS-XE QFP NAT66 prefix hash tables."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._nat64 import (
    IPV6_ADDRESS,
    MISSING,
    NUMBER,
    match_row,
    numbers,
)
from muninn.parsers.iosxe._qfp_nat import HEX, VrfId, fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat66_datapath_prefix import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNat66DatapathPrefixResultWithNulls,
    )


PrefixId = Annotated[str, SchemaDoc("NAT66 prefix ID.")]


class Nat66Prefix(TypedDict):
    """Prefix addresses, hash index, checksum, and translation counts."""

    hash_index: NotRequired[int]
    length: NotRequired[int]
    inside: str
    outside: str
    inc_csum: NotRequired[str]
    in2out: NotRequired[int]
    out2in: NotRequired[int]
    egress_ifh: NotRequired[str]
    ra: NotRequired[int | str]


class ShowPlatformHardwareQfpActiveFeatureNat66DatapathPrefixResult(TypedDict):
    """Hash table parameters and NAT66 prefixes by VRF and ID."""

    prefix_hasht: NotRequired[str]
    max: NotRequired[int]
    chunk: NotRequired[str]
    hash_salt: NotRequired[int]
    vrfs: dict[VrfId, dict[PrefixId, Nat66Prefix]]
    total_prefixes: NotRequired[int]


_HEADER = re.compile(
    rf"prefix hasht (?P<prefix_hasht>{HEX}|{MISSING}) max (?P<max>{NUMBER}) "
    rf"chunk (?P<chunk>{HEX}|{MISSING}) hash_salt (?P<hash_salt>{NUMBER})"
)
_PREFIX = re.compile(
    rf"NAT66 hash\[(?P<hash_index>{NUMBER})\] id\((?P<id>\d+)\) "
    rf"len\((?P<length>{NUMBER})\) vrf\((?P<vrf>\d+)\) "
    rf"in: (?P<inside>{IPV6_ADDRESS}) out: (?P<outside>{IPV6_ADDRESS}) "
    rf"inc_csum: (?P<inc_csum>{HEX}|{MISSING}) in2out: (?P<in2out>{NUMBER}) "
    rf"out2in: (?P<out2in>{NUMBER}) egress_ifh (?P<egress_ifh>{HEX}|{MISSING}) "
    rf"ra (?P<ra>{MISSING}|\S+)"
)
_TOTAL = re.compile(rf"Total Prefixes: (?P<total_prefixes>{NUMBER})")


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature nat66 datapath prefix"
)
class ShowPlatformHardwareQfpActiveFeatureNat66DatapathPrefixParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNat66DatapathPrefixResult,
        "ShowPlatformHardwareQfpActiveFeatureNat66DatapathPrefixResultWithNulls",
    ]
):
    """Parse QFP NAT66 prefix hash tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNat66DatapathPrefixResult:
        """Preserve IPv6 spelling and the printed total."""
        lines = [" ".join(line.split()) for line in cli_lines(output)]
        if not lines:
            raise ValueError("Missing NAT66 hash table")
        result: dict = fields(match_row(_HEADER, lines[0]))
        vrfs: dict[str, dict[str, Nat66Prefix]] = {}
        for line in lines[1:]:
            if total := _TOTAL.fullmatch(line):
                for key, count in numbers(**total.groupdict()).items():
                    add(result, key, count, line)
            else:
                row = match_row(_PREFIX, line)
                prefix = cast(Nat66Prefix, fields(row, exclude=("id", "vrf")))
                add(vrfs.setdefault(row["vrf"], {}), row["id"], prefix, line)
        if not vrfs and result.get("total_prefixes") != 0:
            raise ValueError("Missing NAT66 prefix rows")
        result["vrfs"] = vrfs
        return cast(
            ShowPlatformHardwareQfpActiveFeatureNat66DatapathPrefixResult, result
        )
