"""Shared route and adjacency hardware details in IOS-XE FED reports."""

import re
from typing import NotRequired, TypedDict

from ._cli import NUMBER, PLACEHOLDER
from ._fed_ifm import entry
from ._fields import CELL
from ._security import Lines, has_value


class State(TypedDict):
    """Outcome of a route or adjacency operation."""

    code: NotRequired[int]
    status: NotRequired[str]
    flags: NotRequired[str]


class NextHop(TypedDict):
    """SDK next hop and outgoing port."""

    oid: str
    dev: str
    gid: str
    macaddr: NotRequired[str]
    nh_type: NotRequired[str]
    nh_type_code: NotRequired[int]
    outgoing_port_oid: NotRequired[str]
    port_type: NotRequired[str]
    port_type_code: NotRequired[int]


class SdkObject(TypedDict):
    """SDK object for an ASIC, with optional port or next hop data."""

    oid: str
    devid: str
    asic: str
    object_type: NotRequired[str]
    l3_ac_port_active: NotRequired[int]
    interface_mac: NotRequired[str]
    fec_destination_oid: NotRequired[str]
    fec_dev: NotRequired[str]
    destination_type: NotRequired[str]
    next_hop: NotRequired[NextHop]


class Adjacency(TypedDict):
    """Adjacency hardware details, including current and previous next hops."""

    objid: str
    ipv4: NotRequired[str]
    nh_type: NotRequired[str]
    iif_id: NotRequired[str]
    ether_type: NotRequired[str]
    child_count: NotRequired[int]
    srcmac: NotRequired[str]
    dstmac: NotRequired[str]
    state: NotRequired[State]
    fec_oid: NotRequired[str]
    was_nor_nh: NotRequired[int]
    cr_def: NotRequired[int]
    stale: NotRequired[int]
    l3port_valid: NotRequired[int]
    device: NotRequired[str]
    nh_gid: NotRequired[str]
    nh_oid: NotRequired[str]
    old_gid: NotRequired[str]
    old_oid: NotRequired[str]
    parent_oid: NotRequired[str]
    npd_state: NotRequired[State]
    cla_nhtype: NotRequired[str]
    sdk_object: NotRequired[SdkObject]


def state(lines: Lines) -> State | None:
    """Read state with or without the flags suffix."""
    row = lines.take(rf"State:\((-?\d+|{PLACEHOLDER})\) (.+?)(?:,? Flags:({CELL}))?")
    if not row:
        return None
    result = State()
    if has_value(row[1]):
        result["code"] = int(row[1])
    if has_value(row[2]):
        result["status"] = row[2]
    if row[3] and has_value(row[3]):
        result["flags"] = row[3]
    return result


def _next_hop(lines: Lines) -> NextHop:
    lines.take("Next Hop Object:")
    row = lines.expect(r"sdk nexthop oid:([^,]+),dev:([^,]+), gid:([^,]+)(?:,(.+))?")
    mac = rf"macaddr:([^,]+), nh_type:(\S+)\(({NUMBER})\)"
    # Older reports print MAC and type on the same line as the IDs.
    if row[4]:
        info = re.fullmatch(mac, row[4])
        if not info:
            raise ValueError(f"Invalid next hop: {row[0]}")
    else:
        info = lines.expect(mac)
    hop = entry(
        NextHop,
        "oid dev gid macaddr nh_type nh_type_code",
        [row[1], row[2], row[3], *info.groups()],
        row[0],
    )
    if port := lines.take(
        rf"sdk outgoing port oid ([^,]+), porttype:(\S+)\(({NUMBER})\)"
    ):
        hop.update(
            entry(
                NextHop,
                "outgoing_port_oid port_type port_type_code",
                list(port.groups()),
                port[0],
            )
        )
    else:
        lines.take("sdk outgoing port none")
    return hop


def sdk_object(lines: Lines) -> SdkObject | None:
    """Read the SDK object block in compact or expanded form."""
    if not lines.take("SDK Object Details:") and not lines.next_line.startswith(
        "NPD: SDK oid"
    ):
        return None
    row = lines.expect(r"NPD: SDK oid ([^,]+), devid:([^,]+), asic:(\S+)")
    obj = SdkObject(oid=row[1], devid=row[2], asic=row[3])
    if kind := lines.value(r"object type: (.+)"):
        obj["object_type"] = kind
    if lines.take("L3 AC Port Object:"):
        if (active := lines.number(r"sdk l3 ac port obj active: (.+)")) is not None:
            obj["l3_ac_port_active"] = active
        if mac := lines.value(r"MAC address of interface: (\S+)"):
            obj["interface_mac"] = mac
    if fec := lines.take(
        r"sdk fec destination oid:([^,]+),dev:([^,]+), destination_type:(\S+)"
    ):
        obj["fec_destination_oid"], obj["fec_dev"], obj["destination_type"] = (
            fec.groups()
        )
    if lines.next_line.startswith(("Next Hop Object:", "sdk nexthop oid:")):
        obj["next_hop"] = _next_hop(lines)
    return obj


_FEC = (
    rf"(?:NPD: )?fec_oid:({CELL}) was_nor_nh:({NUMBER}) cr_def:({NUMBER}) "
    rf"stale:({NUMBER}) l3port_valid:({NUMBER})"
)
_NPD = (
    rf"NPD: device:(\S+) nh_gid/oid:({PLACEHOLDER}|[^/ ]+)/(\S+) "
    rf"old_gid/oid:({PLACEHOLDER}|[^/ ]+)/(\S+) parent_oid:(\S+)"
)


def _npd(lines: Lines, adj: Adjacency) -> None:
    # The FEC line moves ahead of the next hop line in newer reports.
    fec = lines.take(_FEC)
    if npd := lines.take(_NPD):
        adj.update(
            entry(
                Adjacency,
                "device nh_gid nh_oid old_gid old_oid parent_oid",
                list(npd.groups()),
                npd[0],
            )
        )
    if row := fec or lines.take(_FEC):
        adj.update(
            entry(
                Adjacency,
                "fec_oid was_nor_nh cr_def stale l3port_valid",
                list(row.groups()),
                row[0],
            )
        )
    if (npd or row) and (outcome := state(lines)):
        adj["npd_state"] = outcome
    if kind := lines.value(r"SDK: cla_nhtype:(\S+)"):
        adj["cla_nhtype"] = kind
    if obj := sdk_object(lines):
        adj["sdk_object"] = obj


def adjacency(lines: Lines) -> Adjacency:
    """Read an IPv4 next hop, including its optional hardware programming."""
    row = lines.expect(
        r"ADJ:objid:(\S+) (?:\(IPv4: (\S+)\)\s+)?nh_type:(\S+) "
        rf"iif_id:(\S+) ether_type:(\S+) #child:({NUMBER})"
    )
    adj = entry(
        Adjacency,
        "objid ipv4 nh_type iif_id ether_type child_count",
        [v or "" for v in row.groups()],
        row[0],
    )
    if mac := lines.take(r"srcmac:(\S+) dstmac:(\S+)"):
        adj.update(entry(Adjacency, "srcmac dstmac", list(mac.groups()), mac[0]))
    if outcome := state(lines):
        adj["state"] = outcome
    _npd(lines, adj)
    return adj
