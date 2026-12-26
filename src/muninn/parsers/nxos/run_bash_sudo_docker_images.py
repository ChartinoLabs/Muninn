"""Parse NX-OS Docker images with terminal colors and usage flags."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import present
from muninn.parsers.nxos._tables import wrapped
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.run_bash_sudo_docker_images import (
        RunBashSudoDockerImagesResultWithNulls,
    )


ImageName = Annotated[str, SchemaDoc("Docker image name and tag.")]


class Image(TypedDict):
    """Image sizes retain the unit printed in each cell."""

    id: str
    disk_usage: NotRequired[str]
    content_size: NotRequired[str]
    extra: NotRequired[str]


class RunBashSudoDockerImagesResult(TypedDict):
    """Local Docker images."""

    images: dict[ImageName, Image]


_ROW = re.compile(r"(\S+)\s+([0-9a-f]+)((?:\s+\S+){1,3})")


def _image(match: re.Match[str], header: str) -> Image:
    image = Image(id=match[2])
    # Size columns are right aligned. Offsets follow the ID for long names.
    shift = match.start(2) - header.index("ID")
    cells = list(re.compile(r"\S+").finditer(match[0], match.start(3)))
    if len(cells) == 3 or cells[-1].start() >= header.index("EXTRA") + shift:
        extra = cells.pop()[0]
        if present(extra):
            image["extra"] = extra
    if any(
        present(t[0]) and not re.fullmatch(r"\d+(?:\.\d+)?[a-zA-Z]+", t[0])
        for t in cells
    ):
        raise ValueError(f"Invalid Docker image size: {match[0]}")
    if cells and (
        len(cells) == 2 or cells[-1].start() >= header.index("CONTENT") + shift
    ):
        size = cells.pop()[0]
        if present(size):
            image["content_size"] = size
    if cells and present(cells[0][0]):
        image["disk_usage"] = cells[0][0]
    return image


@register(OS.CISCO_NXOS, "run bash sudo docker images")
class RunBashSudoDockerImagesParser(
    BaseParser[RunBashSudoDockerImagesResult, "RunBashSudoDockerImagesResultWithNulls"]
):
    """Parse Docker images with terminal colors and usage flags."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> RunBashSudoDockerImagesResult:
        """Parse the CLI output."""
        plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
        rows = lines(plain, "run bash sudo docker images")
        header = next(rows, "")
        if re.fullmatch(r"i\s+Info\s+→\s+U\s+In Use", header):
            header = next(rows, "")
        if " ".join(header.split()) != "IMAGE ID DISK USAGE CONTENT SIZE EXTRA":
            raise ValueError(f"Invalid image heading: {header}")
        images: dict[str, Image] = {}
        for row in wrapped(rows, _ROW.pattern):
            if not (m := _ROW.fullmatch(row)):
                raise ValueError(f"Invalid Docker image: {row}")
            insert(images, m[1], _image(m, header), row)
        if not images:
            raise ValueError("No Docker images")
        return {"images": images}
