"""Parse Extreme EXOS 'show version' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import fields, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_version import ShowVersionResultWithNulls

UnitName = Annotated[str, SchemaDoc("Switch or stack slot label.")]
PsuName = Annotated[str, SchemaDoc("Power supply label.")]


class Unit(TypedDict, total=False):
    """Hardware and software identifiers for a switch or stack slot."""

    part_number: str
    serial_number: str
    revision: str
    bootrom: str
    image: str


class PowerSupply(TypedDict, total=False):
    """Power supply description when installed."""

    description: str


class Image(TypedDict):
    """Image release and build information."""

    product: str
    version: str
    patch: NotRequired[str]
    built_by: str
    built_on: str


class ShowVersionResult(TypedDict):
    """Hardware inventory, software image, and supporting versions."""

    units: dict[UnitName, Unit]
    power_supplies: NotRequired[dict[PsuName, PowerSupply]]
    image: Image
    default_bootrom: NotRequired[str]
    alternate_bootrom: NotRequired[str]
    diagnostics: NotRequired[str]
    certified_version: NotRequired[str]
    build_tools_version: NotRequired[str]


_UNIT = re.compile(r"(\S+)\s+(\S+)\s+Rev\s+(\S+)\s+BootROM:\s+(\S+)\s+IMG:\s+(\S+)")
_IMAGE = re.compile(r"Image\s*:\s+(.+?) version (\S+)(?: (\S+))? by (.+)")
_VERSIONS = {
    "Diagnostics": "diagnostics",
    "Certified Version": "certified_version",
    "Build Tools Version": "build_tools_version",
}


def _inventory(rows: list[str]) -> dict[str, object]:
    units: dict[str, Unit] = {}
    supplies: dict[str, PowerSupply] = {}
    for row in rows:
        match = re.fullmatch(r"(Switch|Slot-\d+|PSU-\d+)\s*:\s*(.*)", row)
        if not match:
            raise ValueError(f"Invalid inventory row: {row}")
        name, value = match.groups()
        if name.startswith("PSU-"):
            supply = PowerSupply()
            if populated(value):
                supply["description"] = value
            insert(supplies, name, supply, row)
        else:
            unit = Unit()
            if populated(value):
                info = _UNIT.fullmatch(value)
                if not info:
                    raise ValueError(f"Invalid unit: {row}")
                unit = cast(
                    Unit,
                    fields(
                        row,
                        {
                            "part_number": info[1],
                            "serial_number": info[2],
                            "revision": info[3],
                            "bootrom": info[4],
                            "image": info[5],
                        },
                    ),
                )
            insert(units, name, unit, row)
    if not units:
        raise ValueError("Missing switch inventory")
    result: dict[str, object] = {"units": units}
    if supplies:
        result["power_supplies"] = supplies
    return result


def _versions(rows: list[str]) -> dict[str, object]:
    versions: dict[str, object] = {}
    for row in rows:
        label, sep, value = row.partition(":")
        if match := re.fullmatch(r"BootROM\s*:\s+Default (\S+)\s+Alternate (\S+)", row):
            for key, version in (
                ("default_bootrom", match[1]),
                ("alternate_bootrom", match[2]),
            ):
                if populated(version):
                    insert(versions, key, version, row)
        elif sep and label.strip() in _VERSIONS:
            if populated(value.strip()):
                insert(versions, _VERSIONS[label.strip()], value.strip(), row)
        else:
            raise ValueError(f"Invalid version: {row}")
    return versions


@register(OS.EXTREME_EXOS, "show version")
class ShowVersionParser(BaseParser[ShowVersionResult, "ShowVersionResultWithNulls"]):
    """Parse 'show version'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVersionResult:
        """Parse the output of 'show version'."""
        rows = lines(output)
        index = next(
            (i for i, row in enumerate(rows) if row.startswith("Image")), len(rows)
        )
        result = _inventory(rows[:index])
        if index + 1 >= len(rows) or not (match := _IMAGE.fullmatch(rows[index])):
            raise ValueError(f"Invalid image: {rows[index:]}")
        built = re.fullmatch(r"\s+on (.+)", rows[index + 1])
        if not built:
            raise ValueError(f"Invalid image timestamp: {rows[index + 1]}")
        image = Image(
            product=match[1], version=match[2], built_by=match[4], built_on=built[1]
        )
        if populated(match[3]):
            image["patch"] = match[3]
        result["image"] = image
        result.update(_versions(rows[index + 2 :]))
        return cast(ShowVersionResult, result)
