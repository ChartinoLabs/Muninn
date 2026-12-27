"""Shared IOS-XE FED ACL identifiers, key masks, and SDK entries."""

from typing import Annotated, NotRequired, TypedDict

from muninn.patterns import SEPARATOR_DASH_RE
from muninn.schema import SchemaDoc

from ._fields import add, cli_lines
from ._security import NUMBER, PLACEHOLDER, Lines, has_value

YN = rf"(?:([YN])|{PLACEHOLDER})"

ClassGroupId = Annotated[str, SchemaDoc("ACL class group ID.")]
Direction = Annotated[str, SchemaDoc("ACL direction.")]
Feature = Annotated[str, SchemaDoc("ACL feature name.")]
Protocol = Annotated[str, SchemaDoc("ACL protocol.")]
AsicNumber = Annotated[str, SchemaDoc("ASIC number.")]
KeyField = Annotated[str, SchemaDoc("Printed ACE key field name.")]
ObjectId = Annotated[str, SchemaDoc("SDK ACL object ID.")]


def detail_lines(output: str, title: str) -> Lines:
    """Check the datapath heading and remove the section dividers."""
    rows = [line for line in cli_lines(output) if not SEPARATOR_DASH_RE.fullmatch(line)]
    lines = Lines.from_rows(rows)
    lines.expect(rf"ACLs {title} \(programmed in datapath\)")
    return lines


class KeyMask(TypedDict):
    """One ACE match value and its mask."""

    value: str
    mask: str


def _address(lines: Lines, keys: dict[str, KeyMask]) -> None:
    row = lines.expect(
        r"(ipv[46]_(?:src|dst)|src_mac|dst_mac|mac_dst):\s+value = (\S+)"
        r"(?:\s+mask = (\S+))?"
    )
    mask = row[3] or lines.expect(r"mask = (\S+)")[1]
    add(keys, row[1], KeyMask(value=row[2], mask=mask), row[0])


def _columns(lines: Lines, keys: dict[str, KeyMask]) -> None:
    heading = lines.expect(
        r"(?:proto|ext_h)\s+tos\s+tcp_flg\s+ttl\s+ipv4_flags\s+src_port\s+dst_port"
        r"|proto\s+frag\s+tcp_flg\s+tcp_op\s+src_port\s+dst_port"
        r"|tos\s+ttl\s+cos\s+(?:v4_opt|ext_hdr)\s+src_obj\s+dst_obj"
        r"|cos\s+eth_type\s+vlan_id"
    )[0]
    names = heading.split()
    values = lines.expect(r"V:\s+(0x[\da-fA-F]+(?:\s+0x[\da-fA-F]+)*)")
    masks = lines.expect(r"M:\s+(0x[\da-fA-F]+(?:\s+0x[\da-fA-F]+)*)")
    data, bits = values[1].split(), masks[1].split()
    if len(names) != len(data) or len(names) != len(bits):
        raise ValueError(f"Misaligned key/mask: {heading} {values[0]} {masks[0]}")
    for name, value, mask in zip(names, data, bits, strict=True):
        add(keys, name, KeyMask(value=value, mask=mask), heading)


def key_masks(lines: Lines) -> dict[KeyField, KeyMask]:
    """Pair each address and each column in the V/M rows with its own mask."""
    keys: dict[str, KeyMask] = {}
    _address(lines, keys)
    _address(lines, keys)
    _columns(lines, keys)
    if lines.next_line.startswith("tos "):
        _columns(lines, keys)
    return keys


class Action(TypedDict):
    """Result action and counter in the SDK."""

    punt: NotRequired[bool]
    drop: NotRequired[bool]
    mirror: NotRequired[bool]
    mir_cum: NotRequired[str]
    mir_cmd: NotRequired[str]
    counter: NotRequired[str]
    count: NotRequired[int]


class SdkAce(TypedDict):
    """One ordered hardware entry without a sequence number."""

    protocol: str
    key_mask: dict[KeyField, KeyMask]
    result_action: Action


class SdkAcl(TypedDict):
    """Programmed ACL and the ACEs shown for it."""

    asic: NotRequired[str]
    num_aces: NotRequired[int]
    aces: list[SdkAce]


def _action(lines: Lines) -> Action:
    lines.expect("Result Action")
    row = lines.expect(
        rf"Punt\s*:\s*{YN}?\s+Drop\s*:\s*{YN}?\s+Mir(?:ror)?\s*:\s*{YN}?\s+"
        rf"(?:Mir_Cum:\s*(\S+)\s+Mir_cmd:\s*(\S+)\s+)?Counter:\s*(\S+)\s+\({NUMBER}\)"
    )
    result = Action()
    if has_value(row[6]):
        result["counter"] = row[6]
    if row[7]:
        result["count"] = int(row[7])
    if row[1]:
        result["punt"] = row[1] == "Y"
    if row[2]:
        result["drop"] = row[2] == "Y"
    if row[3]:
        result["mirror"] = row[3] == "Y"
    if row[4] and has_value(row[4]):
        result["mir_cum"] = row[4]
    if row[5] and has_value(row[5]):
        result["mir_cmd"] = row[5]
    return result


def sdk_acls(lines: Lines) -> dict[ObjectId, list[SdkAcl]]:
    """Read the ACLs following a binding or class group header."""
    acls: dict[str, list[SdkAcl]] = {}
    while header := lines.take(
        rf"ACL \((?:asic: (\d+), )?OID: (\S+), No of ACEs: {NUMBER}\)"
    ):
        acl = SdkAcl(aces=[])
        if header[3]:
            acl["num_aces"] = int(header[3])
        if header[1]:
            acl["asic"] = header[1]
        while ace := lines.take(r"(\S+) ACE Key/Mask"):
            acl["aces"].append(
                SdkAce(
                    protocol=ace[1],
                    key_mask=key_masks(lines),
                    result_action=_action(lines),
                )
            )
        if not acl["aces"] and acl.get("num_aces") != 0:
            raise ValueError(f"Missing ACEs after {header[0]}: {lines.next_line}")
        # OIDs are local to each ASIC, but some layouts omit the ASIC number.
        objects = acls.setdefault(header[2], [])
        if any(obj.get("asic") == header[1] for obj in objects):
            raise ValueError(f"Duplicate ACL: {header[0]}")
        objects.append(acl)
    if not acls:
        raise ValueError(f"Expected an SDK ACL: {lines.next_line}")
    return acls
