"""Parse 'show l2rib internal permanently-frozen-list' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.tags import ParserTag

from ._cli import insert
from ._l2route import MacAddress, Topology
from ._routing import MISSING, present
from ._tables import lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_l2rib_internal_permanently_frozen_list import (
        ShowL2ribInternalPermanentlyFrozenListResultWithNulls,
    )


class FrozenMac(TypedDict):
    """Time the MAC address was frozen."""

    frozen_time: NotRequired[str]


class ShowL2ribInternalPermanentlyFrozenListResult(TypedDict):
    """Permanently frozen MAC addresses by L2RIB topology."""

    topologies: dict[Topology, dict[MacAddress, FrozenMac]]


_ROW = re.compile(
    rf"(\d+) ({MAC_ADDRESS})(?: (\S+ \S+ \d+ \d+:\d+:\d+\.\d+ \S+|{MISSING}))?"
)


@register(OS.CISCO_NXOS, "show l2rib internal permanently-frozen-list")
class ShowL2ribInternalPermanentlyFrozenListParser(
    BaseParser[
        ShowL2ribInternalPermanentlyFrozenListResult,
        "ShowL2ribInternalPermanentlyFrozenListResultWithNulls",
    ]
):
    """Parse the NX-OS permanent freeze table."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2ribInternalPermanentlyFrozenListResult:
        """Keep the full timestamp including fractional seconds and time zone."""
        rows = lines(output)
        heading = next(rows, "")
        if heading != "Topology Mac Address Frozen time":
            raise ValueError(f"Unexpected frozen list heading: {heading}")
        topologies: dict[str, dict[str, FrozenMac]] = {}
        for row in rows:
            if SEPARATOR_DASH_SPACE_RE.fullmatch(row):
                continue
            if not (match := _ROW.fullmatch(row)):
                raise ValueError(f"Invalid frozen MAC: {row}")
            entry = FrozenMac()
            if present(match[3]):
                entry["frozen_time"] = match[3]
            insert(topologies.setdefault(match[1], {}), match[2], entry, row)
        if not topologies:
            raise ValueError("No frozen MAC entries")
        return {"topologies": topologies}
