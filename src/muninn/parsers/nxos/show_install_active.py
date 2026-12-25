"""Parse 'show install active' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines, placeholder
from muninn.registry import register
from muninn.schema import ModuleNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_install_active import ShowInstallActiveResultWithNulls


class BootImages(TypedDict):
    """Image paths reported under Boot Images."""

    kickstart_image: NotRequired[str]
    system_image: NotRequired[str]


class ShowInstallActiveResult(TypedDict):
    """Global and module-specific package lists."""

    boot_images: NotRequired[BootImages]
    active_packages: NotRequired[list[str]]
    modules: NotRequired[dict[ModuleNumber, list[str]]]


@register(OS.CISCO_NXOS, "show install active")
class ShowInstallActiveParser(
    BaseParser[ShowInstallActiveResult, "ShowInstallActiveResultWithNulls"]
):
    """Read boot images and active packages by module."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowInstallActiveResult:
        """Parse 'show install active' output."""
        result = ShowInstallActiveResult()
        packages: list[str] | None = None
        for line in lines(output, "show install active"):
            if line == "Boot Images:" and "boot_images" not in result:
                result["boot_images"] = {}
                packages = None
            elif line == "Active Packages:" and "active_packages" not in result:
                packages = []
                result["active_packages"] = packages
            elif match := re.fullmatch(r"Active Packages on Module #(\d+):", line):
                packages = []
                insert(result.setdefault("modules", {}), match[1], packages, line)
            elif packages is not None and re.fullmatch(r"\S+\.bin", line):
                packages.append(line)
            elif "boot_images" in result and (
                image := re.fullmatch(r"(Kickstart|System) Image: (\S+)", line)
            ):
                if not placeholder(image[2]):
                    key = (
                        "kickstart_image" if image[1] == "Kickstart" else "system_image"
                    )
                    insert(
                        cast(dict[str, str], result["boot_images"]), key, image[2], line
                    )
            else:
                raise ValueError(f"Invalid active installation row: {line}")
        if not result:
            raise ValueError("No active installation data")
        return result
