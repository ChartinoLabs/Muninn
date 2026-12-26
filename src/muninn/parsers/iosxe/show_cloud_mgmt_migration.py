"""Parse IOS-XE show cloud-mgmt migration output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import read_fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cloud_mgmt_migration import (
        ShowCloudMgmtMigrationResultWithNulls,
    )


class ShowCloudMgmtMigrationResult(TypedDict):
    """Boot mode and migration state."""

    current_booted_mode: NotRequired[str]
    migration_in_progress: NotRequired[str]


@register(OS.CISCO_IOSXE, "show cloud-mgmt migration")
class ShowCloudMgmtMigrationParser(
    BaseParser[ShowCloudMgmtMigrationResult, "ShowCloudMgmtMigrationResultWithNulls"]
):
    """Parse show cloud-mgmt migration."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowCloudMgmtMigrationResult:
        """Read show cloud-mgmt migration output."""
        lines = Lines(output, "show cloud-mgmt migration")
        lines.expect("Cloud-Mgmt Mode Migration Status")
        lines.expect(r"-+")
        labels = {
            "Current Booted Mode": "current_booted_mode",
            "Migration in Progress": "migration_in_progress",
        }
        fields = read_fields(list(lines.rows), labels, set(), strict=True)
        if not fields:
            raise ValueError("Missing migration status")
        return cast(ShowCloudMgmtMigrationResult, fields)
