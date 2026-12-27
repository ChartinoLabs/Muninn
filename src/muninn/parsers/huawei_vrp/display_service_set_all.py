"""Parse Huawei VRP 'display service-set all' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.huawei_vrp._vrp_fields import columns, count, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_vrp.display_service_set_all import (
        DisplayServiceSetAllResultWithNulls,
    )

ServiceSetId = Annotated[str, SchemaDoc("Service-set ID.")]


class ServiceSet(TypedDict):
    """Service-set name and advertised SSID."""

    name: NotRequired[str]
    ssid: NotRequired[str]


class DisplayServiceSetAllResult(TypedDict):
    """Service sets and the printed total."""

    service_sets: dict[ServiceSetId, ServiceSet]
    total: NotRequired[int]


@register(OS.HUAWEI_VRP, "display service-set all")
class DisplayServiceSetAllParser(
    BaseParser[DisplayServiceSetAllResult, "DisplayServiceSetAllResultWithNulls"]
):
    """Parse 'display service-set all'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> DisplayServiceSetAllResult:
        """Read the reported service set all data."""
        rows = lines(output, aligned=True)
        if " ".join(rows[0].split()) != "ID Name SSID":
            raise ValueError(f"Invalid service-set header: {rows[0]}")
        total = re.fullmatch(r"Total:\s*(\S+)", rows[-1].strip())
        if not total:
            raise ValueError(f"Missing service-set total: {rows[-1]}")
        entries: dict[str, ServiceSet] = {}
        for row in rows[1:-1]:
            identifier, name, ssid = columns(row, rows[0])
            if (
                "  " in name
                and ssid
                and not row[rows[0].index("SSID") - 1].isspace()
                and (padded := re.fullmatch(r"(\d+)\s+(.+?)\s{2,}(.+)", row.strip()))
            ):
                identifier, name, ssid = padded.groups()
            if not identifier.isdecimal() or not (name or ssid):
                raise ValueError(f"Invalid service set: {row}")
            entry = ServiceSet()
            if populated(name):
                entry["name"] = name
            if populated(ssid):
                entry["ssid"] = ssid
            insert(entries, identifier, entry, row)
        result = DisplayServiceSetAllResult(service_sets=entries)
        if (value := count(total[1], rows[-1])) is not None:
            result["total"] = value
        return result
