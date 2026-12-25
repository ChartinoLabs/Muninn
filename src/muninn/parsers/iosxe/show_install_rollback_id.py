"""Parse IOS-XE show install rollback id output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

from .show_install_summary import PackageIdentifier, PackageType, add_package

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_install_rollback_id import (
        ShowInstallRollbackIdResultWithNulls,
    )


class ShowInstallRollbackIdResult(TypedDict):
    """Rollback metadata and package states."""

    rollback_id: str
    created_on: str
    label: NotRequired[str]
    description: NotRequired[str]
    reload_required: NotRequired[str]
    packages: dict[PackageType, dict[PackageIdentifier, list[str]]]


def _package_table(lines: Lines) -> dict[str, dict[str, list[str]]]:
    if lines.take(r"State \(St\): .+,"):
        lines.expect(r"\S+ - .+")
    lines.expect(r"-+")
    lines.expect(r"Type\s+St\s+Filename/Version")
    lines.expect(r"-+")
    packages: dict[str, dict[str, list[str]]] = {}
    while lines.rows and not lines.take("-+"):
        add_package(lines.rows.popleft(), packages, strict=True)
    if not packages:
        raise ValueError("Missing rollback packages")
    return packages


@register(
    OS.CISCO_IOSXE,
    r"show install rollback id (?P<rollback_id>\d+)",
    doc_template="show install rollback id <rollback-id>",
)
class ShowInstallRollbackIdParser(
    BaseParser[ShowInstallRollbackIdResult, "ShowInstallRollbackIdResultWithNulls"]
):
    """Parse show install rollback id output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowInstallRollbackIdResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output))
        header = lines.expect(r"Rollback id - (\d+) \(Created on (.+)\)")
        label = lines.value(r"Label:\s*(.*)")
        description = lines.value(r"Description:\s*(.*)")
        reload_required = lines.value(r"Reload required:\s*(.*)")
        result = ShowInstallRollbackIdResult(
            rollback_id=header[1],
            created_on=header[2],
            packages=_package_table(lines),
        )
        lines.finish()
        if reload_required:
            result["reload_required"] = reload_required
        if label and label != "No Label":
            result["label"] = label
        if description and description != "No Description":
            result["description"] = description
        return result
