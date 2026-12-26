"""Parse IOS-XE show sdm prefer output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset, output_lines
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


class ShowSdmPreferResult(TypedDict):
    """Template features, resource totals and footnotes."""

    template: str
    features: dict[FeatureName, Scale]
    resources: NotRequired[dict[ResourceName, int]]
    notes: NotRequired[list[str]]


_VALUE = re.compile(rf"({NUMBER})(?:\s+\(current\) - ({NUMBER})\s+\(proposed\))?")
_RESERVED = re.compile(r"(\d+)(?: \(([^()\s]+)\))?")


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
    line: str, column: int | None, *, custom: bool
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
    if column is None or len(line) <= column or not line[column - 2 : column].isspace():
        return None
    name = line[:column].strip()
    if not name or not name[0].isalpha():
        return None
    match = _RESERVED.fullmatch(line[column:].strip())
    if not match:
        raise ValueError(f"Malformed reserved scale: {line}")
    entry = Scale(reserved_scale=int(match[1]))
    if match[2] and match[2].isdecimal():
        entry["stats"] = int(match[2])
    elif match[2]:
        entry["marker"] = match[2]
    return name, entry


def _resource(line: str, resources: dict[str, int]) -> None:
    name, value = re.split(r"\s{2,}", line)
    if name in resources:
        raise ValueError(f"Duplicate resource {name}")
    resources[name] = int(value)


def _programmed(line: str, current: Scale | None) -> None:
    if not current or "resource_programmed" in current:
        raise ValueError(f"Unmatched resource: {line}")
    if value := line.partition(":")[2].strip():
        current["resource_programmed"] = value


def _rows(lines: list[str], result: ShowSdmPreferResult, *, custom: bool) -> None:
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
            column = None
            result["resources"] = {}
        elif line.startswith("Resource-Programmed:"):
            _programmed(line, current)
        elif "resources" in result and re.match(
            r"[A-Za-z][\w-]*(?: [\w-]+)*\s{2,}", line
        ):
            _resource(line, result["resources"])
        elif row := _feature(line, column, custom=custom):
            name, current = row
            if name in features:
                raise ValueError(f"Duplicate feature: {line}")
            features[name] = current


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
                _rows(lines[index + 1 :], result, custom=not match[2])
                if result["features"]:
                    return result
        raise ValueError("Missing SDM template or features")
