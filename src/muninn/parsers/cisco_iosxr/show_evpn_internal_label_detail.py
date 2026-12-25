"""Parse IOS-XR show evpn internal-label detail."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
from muninn.registry import register
from muninn.schema import Evi
from muninn.tags import ParserTag

from ._evpn_internal import (
    PathType,
    Resolution,
    path_rows,
    read_table,
    resolution,
    summary_rows,
)
from .show_evpn_internal_label import EthernetTag, NextHop, PathId, SegmentId

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_evpn_internal_label_detail import (
        ShowEvpnInternalLabelDetailResultWithNulls,
    )


class LabelPath(TypedDict):
    """One next hop in a label path list."""

    role: NotRequired[str]
    label: NotRequired[int]


class LabelDetail(TypedDict):
    """Label resolution with legacy or numbered summary paths."""

    encapsulation: NotRequired[str]
    label: NotRequired[int]
    multipaths: NotRequired[Resolution]
    multipaths_internal_label: NotRequired[int]
    pathlists: NotRequired[dict[PathType, dict[NextHop, LabelPath]]]
    paths: NotRequired[dict[NextHop, dict[PathId, LabelPath]]]


Details = dict[Evi, dict[SegmentId, dict[EthernetTag, LabelDetail]]]


def _path(row: re.Match[str], role: str | None, label: str | None) -> LabelPath:
    path = LabelPath()
    if role and not placeholder(role):
        path["role"] = role
    if label and not placeholder(label):
        if not label.isdigit():
            raise ValueError(row[0])
        path["label"] = int(label)
    return path


def _entry(lines: Lines, encap: str, value: str) -> LabelDetail:
    entry = LabelDetail()
    if encap and not placeholder(encap):
        entry["encapsulation"] = encap
    if value and not placeholder(value):
        entry["label"] = int(value)
    if status := resolution(lines):
        entry["multipaths"] = status
    if (multi := lines.take(r"Multi-paths Internal label: (\S+)")) and not placeholder(
        multi[1]
    ):
        if not multi[1].isdigit():
            raise ValueError(multi[0])
        entry["multipaths_internal_label"] = int(multi[1])
    for kind, row in path_rows(lines):
        paths = entry.setdefault("pathlists", {}).setdefault(kind, {})
        check_new(paths, row[3], row[0])
        paths[row[3]] = _path(row, row[2] or row[4], row[5])
    for row in summary_rows(lines):
        summary = entry.setdefault("paths", {}).setdefault(row[3], {})
        check_new(summary, row[1], row[0])
        summary[row[1]] = _path(row, row[2], row[4])
    return entry


@register(
    OS.CISCO_IOSXR,
    r"show evpn internal-label detail location (?P<location>\S+)",
    doc_template="show evpn internal-label detail location <location>",
)
@register(OS.CISCO_IOSXR, "show evpn internal-label detail")
class ShowEvpnInternalLabelDetailParser(
    BaseParser[Details, "ShowEvpnInternalLabelDetailResultWithNulls"]
):
    """Parse IOS-XR show evpn internal-label detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> Details:
        """Read EVI and VPN-ID label layouts."""
        return read_table(output, "Label", _entry)
