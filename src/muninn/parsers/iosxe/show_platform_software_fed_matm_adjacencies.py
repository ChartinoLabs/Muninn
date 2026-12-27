"""Parse IOS-XE FED MATM adjacencies."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

from ._fed_l2 import (
    MODE,
    MODE_DOC,
    SWITCH,
    SWITCH_DOC,
    AdjacencyId,
    adjacency_cells,
    entry,
)
from ._fed_punt import report
from ._fields import add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_matm_adjacencies import (
        ShowPlatformSoftwareFedMatmAdjacenciesResultWithNulls,
    )


class Adjacency(TypedDict, total=False):
    """Adjacency key, encapsulation, and hardware handles."""

    adj_key: str
    encap: str
    link: str
    si_handle: str
    ri_handle: str
    l3mri_handle: str
    di_handle: str
    obj_type: str
    shared: bool


class ShowPlatformSoftwareFedMatmAdjacenciesResult(TypedDict):
    """Adjacencies indexed by VLAN and adjacency ID."""

    vlans: dict[VlanId, dict[AdjacencyId, Adjacency]]


_BASE = "VLAN ADJ_ID ADJ_KEY Encap Link siHandle riHandle "
_FIELDS = "adj_key encap link si_handle ri_handle "
_HEADERS = {
    _BASE + "diHandle Obj_type": _FIELDS + "di_handle obj_type",
    _BASE + "l3mriHandle diHandle Obj_type Shared": _FIELDS
    + "l3mri_handle di_handle obj_type shared",
}


@register(
    OS.CISCO_IOSXE,
    SWITCH + r"matm adjacencies vlan (?P<vlan>\d+)",
    doc_template=SWITCH_DOC + "matm adjacencies vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    MODE + r"matm adjacencies vlan (?P<vlan>\d+)",
    doc_template=MODE_DOC + "matm adjacencies vlan <vlan>",
)
@register(
    OS.CISCO_IOSXE,
    SWITCH + r"matm adjacencies",
    doc_template=SWITCH_DOC + "matm adjacencies",
)
class ShowPlatformSoftwareFedMatmAdjacenciesParser(
    BaseParser[
        ShowPlatformSoftwareFedMatmAdjacenciesResult,
        "ShowPlatformSoftwareFedMatmAdjacenciesResultWithNulls",
    ]
):
    """Parse FED MATM adjacencies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedMatmAdjacenciesResult:
        """Read MATM adjacencies."""
        lines = report(output)
        header = lines.rows.popleft()
        keys = _HEADERS.get(" ".join(header.split()))
        if not keys or not lines.rows:
            raise ValueError(f"Invalid or empty adjacency table: {header}")
        vlans: dict[str, dict[str, Adjacency]] = {}
        for line in lines.rows:
            cells = adjacency_cells(header, line)
            if len(cells) < 3 or not cells[0].isdecimal() or not cells[1].isdecimal():
                raise ValueError(f"Invalid adjacency: {line}")
            row = entry(Adjacency, keys, cells[2:], line)
            add(vlans.setdefault(cells[0], {}), cells[1], row, line)
        return {"vlans": vlans}
