"""Parse ISE configuration and operational backup history."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ise.show_backup_history import ShowBackupHistoryResultWithNulls

BackupFile = Annotated[str, SchemaDoc("Backup file name.")]
RepositoryName = Annotated[str, SchemaDoc("Backup repository name.")]
BackupType = Annotated[
    str,
    SchemaDoc(
        "Backup type, either `CFG` for configuration or `OPS` for operational data."
    ),
]


class Backup(TypedDict):
    """A recorded backup attempt."""

    timestamp: str
    status: str


class History(TypedDict):
    """Files and most recent outcome for one type of backup."""

    files: dict[BackupFile, Backup]
    latest_status: str


class ShowBackupHistoryResult(TypedDict):
    """Backup history by repository and backup type."""

    repositories: dict[RepositoryName, dict[BackupType, History]]


@register(OS.CISCO_ISE, "show backup history")
class ShowBackupHistoryParser(
    BaseParser[ShowBackupHistoryResult, "ShowBackupHistoryResultWithNulls"]
):
    """Read the chronological history printed by the ISE admin CLI."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    _ROW = re.compile(r"(.+?): backup (\S+-(CFG|OPS)-\S+) to repository (\S+): (.+)")

    @classmethod
    def parse(cls, output: str) -> ShowBackupHistoryResult:
        """Keep filenames and timestamps out of the repository identity."""
        result = ShowBackupHistoryResult(repositories={})
        for line in output.splitlines():
            if not line.strip():
                continue
            match = cls._ROW.fullmatch(line.strip())
            if not match:
                raise ValueError(f"Unexpected backup row: {line}")
            timestamp, filename, kind, repository, status = match.groups()
            kinds = result["repositories"].setdefault(repository, {})
            history = kinds.setdefault(kind, History(files={}, latest_status=status))
            history["files"][filename] = Backup(timestamp=timestamp, status=status)
            history["latest_status"] = status
        if not result["repositories"]:
            raise ValueError("No ISE backups")
        return result
