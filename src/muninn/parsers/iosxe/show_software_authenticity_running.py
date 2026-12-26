"""Parse running image and package authenticity on IOS-XE and NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, named_blocks, read_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_software_authenticity_running import (
        ShowSoftwareAuthenticityRunningResultWithNulls,
    )


PackageName = Annotated[str, SchemaDoc("Package filename.")]
ImageName = Annotated[str, SchemaDoc("Image or boot component name.")]


class Signer(TypedDict):
    """Certificate signer identity."""

    common_name: NotRequired[str]
    organization_unit: NotRequired[str]
    organization_name: NotRequired[str]


class Verifier(TypedDict):
    """Name and version of the verifier."""

    name: NotRequired[str]
    version: NotRequired[str]


class Image(TypedDict):
    """Authentication details for one package or boot component."""

    image_type: NotRequired[str]
    signer: NotRequired[Signer]
    certificate_serial_number: NotRequired[str]
    hash_algorithm: NotRequired[str]
    signature_algorithm: NotRequired[str]
    key_version: NotRequired[str]
    verifier: NotRequired[Verifier]


class ShowSoftwareAuthenticityRunningResult(TypedDict):
    """Running packages and boot components."""

    packages: NotRequired[dict[PackageName, Image]]
    images: NotRequired[dict[ImageName, Image]]


_HEADING = re.compile(
    r"(PACKAGE\s+\S+|SYSTEM IMAGE|NXOS IMAGE|MICROLOADER IMAGE|ROMMON|Microloader)"
)
_LABELS = {
    "Image type": "image_type",
    "Common Name": "common_name",
    "Organization Unit": "organization_unit",
    "Organization Name": "organization_name",
    "Certificate Serial Number": "certificate_serial_number",
    "Hash Algorithm": "hash_algorithm",
    "Signature Algorithm": "signature_algorithm",
    "Key Version": "key_version",
    "Verifier Name": "verifier_name",
    "Verifier Version": "verifier_version",
}


def _image(lines: list[str]) -> Image:
    rows = [
        line
        for line in lines
        if not SEPARATOR_DASH_RE.fullmatch(line)
        and line not in {"Signer Information", "Verifier Information"}
    ]
    fields = read_fields(rows, _LABELS, set(), strict=True)
    if not fields:
        raise ValueError(f"Missing image details: {lines}")
    signer = {k: fields.pop(k) for k in Signer.__annotations__ if k in fields}
    verifier = {
        k: fields.pop("verifier_" + k)
        for k in Verifier.__annotations__
        if "verifier_" + k in fields
    }
    image = cast(Image, fields)
    if signer:
        image["signer"] = cast(Signer, signer)
    if verifier:
        image["verifier"] = cast(Verifier, verifier)
    return image


@register(OS.CISCO_NXOS, "show software authenticity running")
@register(OS.CISCO_IOSXE, "show software authenticity running")
class ShowSoftwareAuthenticityRunningParser(
    BaseParser[
        ShowSoftwareAuthenticityRunningResult,
        "ShowSoftwareAuthenticityRunningResultWithNulls",
    ]
):
    """Parse signer and verifier details for running images and packages."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSoftwareAuthenticityRunningResult:
        """Keep packages and boot components in separate collections."""
        result = ShowSoftwareAuthenticityRunningResult()
        for name, lines in named_blocks(cli_lines(output), _HEADING).items():
            if name.startswith("PACKAGE"):
                packages = result.setdefault("packages", {})
                add(packages, name.split()[1], _image(lines), name)
            else:
                result.setdefault("images", {})[name] = _image(lines)
        return result
