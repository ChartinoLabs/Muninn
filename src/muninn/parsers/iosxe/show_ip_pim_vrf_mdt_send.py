"""Parse IOS-XE show ip pim vrf <vrf> mdt send."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._multicast import (
    CELL,
    content_lines,
    counter,
    table_rows,
    unset,
)
from muninn.patterns import IPV4_ADDRESS, IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_pim_vrf_mdt_send import (
        ShowIpPimVrfMdtSendResultWithNulls,
    )


class Mapping(TypedDict):
    """Data MDT used for one source and group."""

    mdt_data_group: NotRequired[str]
    ref_count: NotRequired[int]


class ShowIpPimVrfMdtSendResult(TypedDict):
    """MDT mappings by multicast group and source."""

    groups: dict[GroupAddress, dict[SourceAddress, Mapping]]


@register(
    OS.CISCO_IOSXE,
    r"show ip pim vrf (?P<vrf>[^\s|]+) mdt send",
    doc_template="show ip pim vrf <vrf> mdt send",
)
class ShowIpPimVrfMdtSendParser(
    BaseParser[ShowIpPimVrfMdtSendResult, "ShowIpPimVrfMdtSendResultWithNulls"]
):
    """Parse show ip pim vrf <vrf> mdt send."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpPimVrfMdtSendResult:
        """Read multicast source and group pairs with their data MDT."""
        groups: dict[str, dict[str, Mapping]] = {}
        for line in table_rows(
            content_lines(output), "(source, group) MDT-data group ref_count"
        ):
            match = re.fullmatch(
                rf"\(({IPV4_ADDRESS}),\s*({IPV4_ADDRESS})\)\s+({CELL})(?:\s+({CELL}))?",
                line,
            )
            if not match:
                raise ValueError(f"Invalid MDT send row: {line}")
            source, group, mdt, refs = match.groups("")
            entry = Mapping()
            if not unset(mdt):
                if not IPV4_ADDRESS_RE.fullmatch(mdt):
                    raise ValueError(f"Invalid MDT data group: {line}")
                entry["mdt_data_group"] = mdt
            if (count := counter(refs, line)) is not None:
                entry["ref_count"] = count
            add(groups.setdefault(group, {}), source, entry, line)
        return {"groups": groups}
