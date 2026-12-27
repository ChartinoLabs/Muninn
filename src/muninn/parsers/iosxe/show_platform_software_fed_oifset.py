"""Parse IOS-XE FED outgoing interface set statistics."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_mcast import Counts, summary_fields, unique_label
from muninn.parsers.iosxe._fields import CELL, cli_lines
from muninn.parsers.iosxe._multicast import read_fields
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_oifset import (
        ShowPlatformSoftwareFedOifsetResultWithNulls,
    )


class ShowPlatformSoftwareFedOifsetResult(TypedDict, total=False):
    """Set and interface counts, most recent URIDs, and change rates."""

    l2m_fset: Counts
    l2m_vp_oif: Counts
    l2m_fset_last_used_urid: str
    l2m_fset_changes_per_second_approx: int
    l3m_fset: Counts
    l3m_oif: Counts
    l3m_fset_last_used_urid: str
    l3m_fset_changes_per_second_approx: int
    l3m_fset_oif_last_used_urid: str
    l3m_fset_oif_changes_per_second_approx: int
    oif_obj_fset: Counts


_URIDS = {
    "L2M Fset": "l2m_fset",
    "L3M Fset": "l3m_fset",
    "L3M Fset Oif": "l3m_fset_oif",
}
_PATTERNS = tuple(
    rf"{label} Last Used Urid\s*:\s*(?P<{key}_last_used_urid>{CELL})\s+"
    rf"\(changes/sec:\s*(?P<{key}_changes_per_second_approx>.+?) approx\.\)"
    for label, key in _URIDS.items()
)


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) oifset",
    doc_template="show platform software fed switch <switch> oifset",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) oifset",
    doc_template="show platform software fed <mode> oifset",
)
class ShowPlatformSoftwareFedOifsetParser(
    BaseParser[
        ShowPlatformSoftwareFedOifsetResult,
        "ShowPlatformSoftwareFedOifsetResultWithNulls",
    ]
):
    """Read FED outgoing interface set statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedOifsetResult:
        """Parse outgoing interface set statistics."""
        fields, rest = summary_fields(
            cli_lines(output),
            {
                "L2M Fset Current Count / Max Reached": "l2m_fset",
                "L2M current vp_oif count / Max Reached": "l2m_vp_oif",
                "L3M Fset Current Count / Max Reached": "l3m_fset",
                "L3M current oif count / Max Reached": "l3m_oif",
                "Oif_Obj Fset Current Count / Max Reached": "oif_obj_fset",
            },
        )
        rates = {f"{key}_changes_per_second_approx" for key in _URIDS.values()}
        seen: set[str] = set()
        for line in rest:
            unique_label(line, seen)
            read_fields(fields, line, _PATTERNS, rates)
        if not fields:
            raise ValueError("Missing Fset statistics")
        return cast(ShowPlatformSoftwareFedOifsetResult, fields)
