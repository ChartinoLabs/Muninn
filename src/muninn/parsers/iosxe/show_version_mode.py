"""IOS-XE package inventories from show version <mode>."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_version_mode import ShowVersionModeResultWithNulls

PackageLocation = Annotated[
    str, SchemaDoc("Processor or slot where the package resides.")
]
PackageRole = Annotated[str, SchemaDoc("Package role, such as `rp_base`.")]


class PackageEntry(TypedDict):
    """Package details at one location for one role."""

    name: str
    status: str
    file: str
    version: NotRequired[str]
    built: NotRequired[str]
    built_by: NotRequired[str]
    file_sha1_checksum: NotRequired[str]


class ShowVersionModeResult(TypedDict):
    """Packages keyed by location and then role."""

    packages: dict[PackageLocation, dict[PackageRole, PackageEntry]]


_PACKAGE = re.compile(
    r"Package: ([^,\n]+), version: (\S+), status: (\S+)\n"
    r"Role: (.+)\n"
    r"File: (\S+), on: (\S+)\n"
    r"Built: (\S+), by: (\S+)\n"
    r"File SHA1 checksum: (\S+)"
)


def _parse_package(block: list[str]) -> tuple[str, str, PackageEntry]:
    match = _PACKAGE.fullmatch("\n".join(block))
    if not match:
        msg = f"Invalid package block: {block}"
        raise ValueError(msg)
    name, version, status, role, file, location, built, builder, checksum = (
        match.groups()
    )
    entry = PackageEntry(name=name, status=status, file=file)
    if version != "n/a":
        entry["version"] = version
    if built != "n/a":
        entry["built"] = built
    if builder != "n/a":
        entry["built_by"] = builder
    if checksum != "n/a":
        entry["file_sha1_checksum"] = checksum
    return location, role, entry


@register(
    OS.CISCO_IOSXE,
    r"show version switch (?P<switch_number>\d+) (?P<route_processor>[^\s|]+) "
    r"(?P<mode>installed|running)",
    doc_template="show version switch <switch-number> <route-processor> <mode>",
)
@register(
    OS.CISCO_IOSXE,
    r"show version (?P<mode>installed|running)",
    doc_template="show version <mode>",
)
class ShowVersionModeParser(
    BaseParser[ShowVersionModeResult, "ShowVersionModeResultWithNulls"]
):
    """Parse software packages by processor or slot and role."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVersionModeResult:
        """Parse the complete five-line records."""
        labels = ("Package:", "Role:", "File:", "Built:", "File SHA1 checksum:")
        lines = [
            line
            for line in map(str.strip, output.splitlines())
            if line.startswith(labels)
        ]
        if not lines:
            msg = "Missing package inventory"
            raise ValueError(msg)
        packages: dict[str, dict[str, PackageEntry]] = {}
        for start in range(0, len(lines), 5):
            location, role, entry = _parse_package(lines[start : start + 5])
            roles = packages.setdefault(location, {})
            if role in roles:
                msg = f"Duplicate package role {role} at {location}"
                raise ValueError(msg)
            roles[role] = entry
        return {"packages": packages}
