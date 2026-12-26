"""Parse NX-OS running containers with a health check."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import row_fields
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.run_bash_sudo_docker_ps import (
        RunBashSudoDockerPsResultWithNulls,
    )


ContainerId = Annotated[str, SchemaDoc("Docker container ID.")]


class Container(TypedDict, total=False):
    """Container image, launch command, and runtime state."""

    image: str
    command: str
    created: str
    status: str
    ports: str
    names: str


class RunBashSudoDockerPsResult(TypedDict):
    """Running containers by ID."""

    containers: dict[ContainerId, Container]


_HEADER = "CONTAINER ID IMAGE COMMAND CREATED STATUS PORTS NAMES"
_ROW = re.compile(
    r'([0-9a-f]+)\s+(?P<image>\S+)\s+"(?P<command>.+)"\s+'
    r"(?P<created>\S+(?: \S+)*)\s{2,}(?P<status>\S+(?: \S+)*)"
    r"\s{2,}(?:(?P<ports>\S+(?: \S+)*)\s{2,})?(?P<names>\S+)"
)


@register(OS.CISCO_NXOS, "run bash sudo docker ps")
class RunBashSudoDockerPsParser(
    BaseParser[RunBashSudoDockerPsResult, "RunBashSudoDockerPsResultWithNulls"]
):
    """Parse running containers with a health check."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> RunBashSudoDockerPsResult:
        """Parse the CLI output."""
        rows = lines(output, "run bash sudo docker ps")
        header = next(rows, "")
        if " ".join(header.split()) != _HEADER:
            raise ValueError(f"Expected Docker columns: {header}")
        containers: dict[str, Container] = {}
        for row in rows:
            if not (m := _ROW.fullmatch(row)):
                raise ValueError(f"Invalid container: {row}")
            insert(containers, m[1], cast(Container, row_fields(m)), row)
        if not containers:
            raise ValueError("No Docker containers")
        return {"containers": containers}
