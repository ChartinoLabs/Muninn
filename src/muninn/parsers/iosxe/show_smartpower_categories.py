"""Parse IOS-XE 'show smartpower categories' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset, output_lines
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._l2vpn import match_columns
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_smartpower_categories import (
        ShowSmartpowerCategoriesResultWithNulls,
    )


PowerLevel = Annotated[str, SchemaDoc("SmartPower level number.")]


class CategoryEntry(TypedDict, total=False):
    """Label, color, and feature mapping for a power level."""

    label: str
    color: str
    feature_mapping: str


class ShowSmartpowerCategoriesResult(TypedDict):
    """Power categories by level."""

    levels: dict[PowerLevel, CategoryEntry]


_ROW = re.compile(rf"(\d+)\s+({CELL})\s+({CELL})\s+({CELL})")


@register(OS.CISCO_IOSXE, "show smartpower categories")
class ShowSmartpowerCategoriesParser(
    BaseParser[
        ShowSmartpowerCategoriesResult, "ShowSmartpowerCategoriesResultWithNulls"
    ]
):
    """Parse SmartPower category definitions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSmartpowerCategoriesResult:
        """Keep unmapped levels without a feature mapping."""
        levels: dict[str, CategoryEntry] = {}
        starts: list[int] = []
        for raw in output_lines(output, "smartpower categories"):
            line = raw.strip()
            if " ".join(line.split()) == "Level Label Color Feature Mapping":
                starts = [
                    raw.index(label) for label in ("Level", "Label", "Color", "Feature")
                ]
                continue
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if not starts:
                raise ValueError(f"Missing SmartPower category heading before: {line}")
            match = match_columns(_ROW, raw, starts)
            level, label, color, mapping = match.groups()
            entry = CategoryEntry()
            if not is_unset(label):
                entry["label"] = label
            if not is_unset(color):
                entry["color"] = color
            if not is_unset(mapping):
                entry["feature_mapping"] = mapping
            add(levels, level, entry, line)
        if not levels:
            raise ValueError("Missing SmartPower categories")
        return {"levels": levels}
