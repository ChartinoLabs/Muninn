"""Parse IOS-XE object manager status and errors."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines, labeled_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_object_manager_object import (
        ShowObjectManagerObjectResultWithNulls,
    )

ObjectId = Annotated[str, SchemaDoc("Object identifier.")]


class ManagedObject(TypedDict, total=False):
    """Object description and status with optional type and lock details."""

    description: str
    obj_type_id: str
    obj_type: str
    status: str
    epoch: int
    client_data: str
    pre_lock_count: int
    post_lock_count: int


class ShowObjectManagerObjectResult(TypedDict):
    """Objects indexed by object identifier."""

    objects: dict[ObjectId, ManagedObject]


_LABELS = {
    "Description": "description",
    "Obj type id": "obj_type_id",
    "Obj type": "obj_type",
    "Status": "status",
    "Epoch": "epoch",
    "Client data": "client_data",
    "Pre-lock count": "pre_lock_count",
    "Post-lock count": "post_lock_count",
}


def _object(body: list[str]) -> ManagedObject:
    rows = []
    for line in body:
        if line.startswith("Status:"):
            rows.extend(line.split(","))
        else:
            rows.append(line)
    if not rows:
        raise ValueError("Missing object details")
    entry = cast(
        ManagedObject,
        labeled_fields(rows, _LABELS, {"epoch", "pre_lock_count", "post_lock_count"}),
    )
    description = entry.get("description", "")
    if description.startswith("Tx Channel "):
        name, comma, details = description.removeprefix("Tx Channel ").partition(",")
        interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
        entry["description"] = f"Tx Channel {interface}{comma}{details}"
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager switch (?P<switch>\S+) F0 "
    r"object (?P<object>\S+)",
    doc_template=(
        "show platform software object-manager switch <switch> F0 object <object>"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager f0 object (?P<object>\S+) "
    r"(?P<identifier>\S+)",
    doc_template=(
        "show platform software object-manager f0 object <object> <identifier>"
    ),
)
@register(OS.CISCO_IOSXE, "show platform software object-manager F0 error-object")
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager (?P<scope>\S+) "
    r"(?P<state>\S+) F0 error-object",
    doc_template=(
        "show platform software object-manager <scope> <state> F0 error-object"
    ),
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software object-manager switch (?P<switch>\S+) fp "
    r"active error",
    doc_template=(
        "show platform software object-manager switch <switch> fp active error"
    ),
)
class ShowObjectManagerObjectParser(
    BaseParser[ShowObjectManagerObjectResult, "ShowObjectManagerObjectResultWithNulls"]
):
    """Parse object manager status and errors."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowObjectManagerObjectResult:
        """Read object manager status and errors."""
        result = ShowObjectManagerObjectResult(objects={})
        for heading, body in blocks(cli_lines(output), r"Object identifier:\s*(\S+)"):
            add(result["objects"], heading[1], _object(body), heading[0])
        if not result["objects"]:
            raise ValueError("Missing object identifiers")
        return result
