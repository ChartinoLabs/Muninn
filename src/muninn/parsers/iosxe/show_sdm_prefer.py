"""Parse IOS-XE show sdm prefer output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset, output_lines
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdm_prefer import ShowSdmPreferResultWithNulls

FeatureName = Annotated[str, SchemaDoc("Feature name.")]
ResourceName = Annotated[str, SchemaDoc("Resource name.")]


class Scale(TypedDict):
    """Allocation for a template feature."""

    current: NotRequired[int]
    proposed: NotRequired[int]
    reserved_scale: NotRequired[int]
    stats: NotRequired[int]
    resource_programmed: NotRequired[str]
    marker: NotRequired[str]
    reserved_scale_marker: NotRequired[str]


class ShowSdmPreferResult(TypedDict):
    """Template features, resource totals and footnotes."""

    template: str
    features: dict[FeatureName, Scale]
    resources: NotRequired[dict[ResourceName, int]]
    notes: NotRequired[list[str]]


_VALUE = re.compile(rf"({NUMBER})(?:\s+\(current\) - ({NUMBER})\s+\(proposed\))?")
_RESERVED = re.compile(rf"({NUMBER})(?: \(([^()\s]+)\))?")


def _allocation(line: str) -> tuple[str, Scale]:
    name, sep, value = line.partition(":")
    match = _VALUE.fullmatch(value.strip())
    if not sep or not name[:1].isalpha() or not match:
        raise ValueError(f"Malformed allocation: {line}")
    entry = Scale()
    if not is_unset(match[1]):
        entry["current"] = int(match[1])
    if match[2] and not is_unset(match[2]):
        entry["proposed"] = int(match[2])
    if name.endswith("*"):
        entry["marker"] = "*"
    return name.removesuffix("*").strip(), entry


def _feature(
    line: str, column: int | None, *, custom: bool, paired: bool
) -> tuple[str, Scale] | None:
    if custom:
        return _allocation(line)
    name, sep, value = line.partition(":")
    if (
        sep
        and column is None
        and re.match(r"(?:\s{2,}\d|\s{4,})", value)
        and name[:1].isalpha()
    ):
        return _allocation(line)
    if column is None or len(line) <= column:
        return None
    if not line[column - 2 : column].isspace():
        # A long label can leave just one separating space.
        if paired and (row := re.fullmatch(rf"([A-Za-z].+?)\s+({NUMBER}.*)", line)):
            return _scale(line, row[1], row[2])
        return None
    name = line[:column].strip()
    if not name or not name[0].isalpha():
        return None
    return _scale(line, name, line[column:].strip())


def _scale(line: str, name: str, value: str) -> tuple[str, Scale]:
    if "(current)" in value and "(proposed)" in value:
        allocation = value.removesuffix(" (**)")
        name, entry = _allocation(f"{name}: {allocation}")
        if allocation != value:
            entry["reserved_scale_marker"] = "**"
        return name, entry
    match = _RESERVED.fullmatch(value)
    if not match:
        raise ValueError(f"Malformed reserved scale: {line}")
    entry = Scale()
    if not is_unset(match[1]):
        entry["reserved_scale"] = int(match[1])
    if match[2] and match[2].isdecimal():
        entry["stats"] = int(match[2])
    elif match[2]:
        entry["marker"] = match[2]
    return name, entry


def _resource(line: str, resources: dict[str, int]) -> None:
    name, value = re.split(r"\s{2,}", line, maxsplit=1)
    if name in resources:
        raise ValueError(f"Duplicate resource: {line}")
    if is_unset(value):
        return
    try:
        resources[name] = int(value)
    except ValueError as exc:
        raise ValueError(f"Invalid SDM resource: {line}") from exc


def _programmed(line: str, current: Scale | None) -> None:
    if not current or "resource_programmed" in current:
        raise ValueError(f"Unmatched resource: {line}")
    if value := line.partition(":")[2].strip():
        current["resource_programmed"] = value


def _paired_table(lines: list[str]) -> bool:
    """Only a current/proposed pair in a reserved-scale column selects this layout."""
    for row in lines:
        if row.startswith("Feature-Name") and "Reserved-Scale" in row:
            column = row.index("Reserved-Scale")
            return any(
                line[:1].isalpha()
                and line[column - 2 : column].isspace()
                and "(current)" in line[column:]
                and "(proposed)" in line[column:]
                for line in lines
            )
    return False


def _rows(
    lines: list[str], result: ShowSdmPreferResult, *, custom: bool, paired: bool
) -> None:
    features = result["features"]
    column = None
    current = None
    for line in lines:
        if line.startswith("Feature-Name") and "Reserved-Scale" in line:
            column = line.index("Reserved-Scale")
        elif line.startswith(("(*)", "(**)", "Ipv4/Ipv6 Direct and Indirect")) or (
            custom and line == "The proposed values will take effect post reload."
        ):
            result.setdefault("notes", []).append(line)
        elif line == "Resource scale information":
            if paired and "resources" in result:
                raise ValueError(f"Repeated SDM heading: {line}")
            column = None
            current = None if paired else current
            result["resources"] = {}
        elif line.startswith("Resource-Programmed:"):
            _programmed(line, current)
        elif "resources" in result and re.match(
            r"[A-Za-z][\w-]*(?: [\w-]+)*\s{2,}", line
        ):
            _resource(line, result["resources"])
        elif row := _feature(line, column, custom=custom, paired=paired):
            name, current = row
            add(features, name, current, line)
        elif paired:
            raise ValueError(f"Unexpected SDM row: {line}")


@register(OS.CISCO_IOSXE, "show sdm prefer custom")
@register(OS.CISCO_IOSXE, r"show sdm prefer")
class ShowSdmPreferParser(
    BaseParser[ShowSdmPreferResult, "ShowSdmPreferResultWithNulls"]
):
    """Parse sdm prefer data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSdmPreferResult:
        """Extract the reported values."""
        rows = output_lines(output, r"sdm prefer(?: custom)?")
        lines = [line.strip() for line in rows]
        for index, line in enumerate(lines):
            if match := re.fullmatch(r"This is the (.+) template(\.?)", line):
                result = ShowSdmPreferResult(template=match[1], features={})
                # The custom report omits the period and contains allocations only.
                body = lines[index + 1 :]
                paired = _paired_table(body)
                if paired:
                    for prefix in lines[:index]:
                        if prefix != "Showing SDM Template Info":
                            raise ValueError(f"Unexpected SDM row: {prefix}")
                _rows(body, result, custom=not match[2], paired=paired)
                if result["features"]:
                    return result
        raise ValueError("Missing SDM template or features")
