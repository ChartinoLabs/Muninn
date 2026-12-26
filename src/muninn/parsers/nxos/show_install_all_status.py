"""Parse NX-OS 'show install all status' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._tables import blocks, check_new, fields, present, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_install_all_status import (
        ShowInstallAllStatusResultWithNulls,
    )


ImageName = Annotated[str, SchemaDoc("Image name.")]


class Image(TypedDict, total=False):
    """Running and proposed versions of one module image."""

    running_version: str
    new_version: str
    upgrade_required: str


class Compatibility(TypedDict, total=False):
    """Module compatibility check."""

    bootable: str
    impact: str
    install_type: str
    reason: str


class Step(TypedDict):
    """Timestamped operation, including any failure diagnostics."""

    start_time: str
    module: NotRequired[str]
    operation: str
    status: NotRequired[str]
    end_time: NotRequired[str]
    warning: NotRequired[str]
    return_code: NotRequired[str]
    return_message: NotRequired[str]
    pre_upgrade_check: NotRequired[str]
    pre_upgrade_return_code: NotRequired[str]
    pre_upgrade_message: NotRequired[str]
    service: NotRequired[str]
    vdc: NotRequired[str]
    service_message: NotRequired[str]


class ShowInstallAllStatusResult(TypedDict):
    """Installation history, module tables, and progress messages."""

    steps: list[Step]
    images: NotRequired[dict[ModuleNumber, dict[ImageName, Image]]]
    compatibility: NotRequired[dict[ModuleNumber, Compatibility]]
    reload: NotRequired[str]
    install_status: NotRequired[str]


_IMAGES = "Images will be upgraded according to following table:"
_COMPATIBILITY = "Compatibility check is done:"
_SECTION = rf"(?:(?:Module (\d+): )?<([^>]+)>|{_IMAGES}|{_COMPATIBILITY})"
_DIAGNOSTICS = (
    r"-- (?P<status>.+?)\.? <(?P<end_time>[^>]+)>",
    r"Warning: (?P<warning>.+)",
    r"Return code (?P<return_code>\S+) \((?:\(null\)|(?P<return_message>.+))\)\.",
    r"Pre-upgrade check (?P<pre_upgrade_check>.+?)\. "
    r"Return code (?P<pre_upgrade_return_code>\S+) "
    r"\((?:\(null\)|(?P<pre_upgrade_message>.+))\)\.",
    r'Service "(?P<service>[^"]+)" in vdc (?P<vdc>\d+): (?P<service_message>.+)',
)


def _step(header: re.Match[str], rows: list[str]) -> Step:
    if not rows:
        raise ValueError(f"Missing installation step: {header[0]}")
    operation = rows[0]
    details = rows[1:]
    if operation.startswith('"') and details and details[0].endswith('".'):
        operation += " " + details.pop(0)
    if not operation.endswith(".") or operation.startswith("-- "):
        raise ValueError(f"Invalid installation operation: {operation}")
    step = Step(start_time=header[2], operation=operation)
    if header[1]:
        step["module"] = header[1]
    for line in details:
        if not fields(line, _DIAGNOSTICS, step, set()):
            raise ValueError(f"Invalid step detail: {line}")
    return step


def _rows(output: str) -> Iterator[str]:
    """Preserve blank module cells before stripping right-aligned padding."""
    starts: list[int] = []
    for raw in raw_lines(output):
        line = raw.strip()
        if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            starts = [m.start() for m in re.finditer("-+", raw)]
        elif len(starts) == 5 and line.split()[0].isdecimal() and len(raw) >= starts[1]:
            # Mark empty columns without cutting through long values.
            for a, b in zip(starts[1:], [*starts[2:], None], strict=True):
                if not raw[a:b].strip():
                    raw = raw[:a].ljust(a) + "- " + raw[a + 2 :]
            line = raw.strip()
        else:
            starts = []
        yield line


def _images(result: ShowInstallAllStatusResult, rows: list[str]) -> None:
    check_new(result, "images", _IMAGES)
    result["images"] = {}
    columns = "Module Image Running-Version(pri:alt) New-Version Upg-Required"
    for line in rows:
        if " ".join(line.split()) == columns or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        if fields(
            line,
            (
                r"(?P<reload>Switch will be reloaded .+)",
                r"(?P<install_status>Install is .+)",
            ),
            result,
            set(),
        ):
            continue
        if not (m := re.fullmatch(r"(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", line)):
            raise ValueError(f"Invalid upgrade row: {line}")
        if not present(m[2]):
            raise ValueError(f"Missing image: {line}")
        image = Image()
        if present(m[3]):
            image["running_version"] = m[3]
        if present(m[4]):
            image["new_version"] = m[4]
        if present(m[5]):
            image["upgrade_required"] = m[5]
        insert(result["images"].setdefault(m[1], {}), m[2], image, line)


def _compatibility(rows: list[str]) -> dict[str, Compatibility]:
    modules: dict[str, Compatibility] = {}
    for line in rows:
        if (
            " ".join(line.split()) == "Module bootable Impact Install-type Reason"
            or SEPARATOR_DASH_SPACE_RE.fullmatch(line)
        ):
            continue
        module, _, data = line.partition(" ")
        entry = Compatibility()
        pattern = (
            r"(?P<bootable>\S+) (?P<impact>\S+) (?P<install_type>\S+) (?P<reason>.+)",
        )
        if not module.isdecimal() or not fields(
            " ".join(data.split()), pattern, entry, set()
        ):
            raise ValueError(f"Invalid compatibility row: {line}")
        insert(modules, module, entry, line)
    return modules


@register(OS.CISCO_NXOS, "show install all status")
class ShowInstallAllStatusParser(
    BaseParser[ShowInstallAllStatusResult, "ShowInstallAllStatusResultWithNulls"]
):
    """Parse show install all status on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInstallAllStatusResult:
        """Read the CLI output."""
        result = ShowInstallAllStatusResult(steps=[])
        for header, rows in blocks(_rows(output), _SECTION):
            if header[0] == _IMAGES:
                _images(result, rows)
            elif header[0] == _COMPATIBILITY:
                check_new(result, "compatibility", header[0])
                result["compatibility"] = _compatibility(rows)
            else:
                result["steps"].append(_step(header, rows))
        if not result["steps"]:
            raise ValueError("No installation steps")
        return result
