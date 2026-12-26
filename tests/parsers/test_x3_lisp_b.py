"""Exercise IOS-XE LISP table boundaries, state values, and duplicate keys."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError, ParserNotFoundError


def _capture(command: str) -> str:
    directory = (
        Path(__file__).parent
        / "iosxe"
        / command.replace(" ", "_").replace("/", "_").replace("*", "all")
    )
    return next(directory.glob("001_*/input.txt")).read_text()


@pytest.mark.parametrize(
    "suffix",
    [
        "instance-id 101 decapsulation filter",
        "instance-id 4100 dynamic-eid",
        "eid-table vlan 101 dynamic-eid summary",
        "instance-id 1031 ethernet map-cache reverse-address-resolution",
        "instance-id 101 ethernet publication",
        "instance-id 101 ethernet publication aabb.cc00.c901/48",
        "0 instance-id 101 ethernet publisher",
        "instance-id 101 ethernet server",
    ],
)
def test_unreadable_row(runtime: Muninn, suffix: str) -> None:
    """Reject an unreadable row even after a complete table."""
    command = f"show lisp {suffix}"
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, _capture(command) + "\nbad row")


def test_duplicate_publication(runtime: Muninn) -> None:
    """A publisher may publish multiple prefixes but cannot repeat a row."""
    command = "show lisp instance-id 101 ethernet publication"
    output = _capture(command).rstrip()
    with pytest.raises(ParseError, match="Duplicate"):
        runtime.parse("iosxe", command, output + "\n" + output.splitlines()[-1])


def test_publisher_state(runtime: Muninn) -> None:
    """Keep unfamiliar multiword states and omit placeholder session types."""
    command = "show lisp 0 instance-id 101 ethernet publisher"
    output = _capture(command).replace("Reachable", "Server unavailable")
    output = output.replace("Up               T", "Down             -")
    result = runtime.parse("iosxe", command, output)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " address-resolution", output)
    publisher = result["publishers"]["100.100.100.100"]
    assert publisher["state"] == "Server unavailable"
    assert publisher["session"] == "Down"
    assert "type" not in publisher


def test_partial_locator(runtime: Muninn) -> None:
    """A down locator can have no probe history or weight."""
    suffix = "ethernet map-cache reverse-address-resolution"
    output = _capture(f"show lisp instance-id 1031 {suffix}")
    output = output.replace("admin-down", "down").replace("255/0         -", "255/N/A")
    command = f"sh lisp locator-table default instance-id 1031 {suffix}"
    output = f"R1# {command}\n{output}\nR1#".replace("\n", "\r\n")
    result = runtime.parse("iosxe", command, output)
    table = result["routers"]["0"]["1031"]["address_families"]["MAC"]
    locator = table["prefixes"]["aabb.cc00.ca00/48"]["locators"]["192.168.3.3"]
    assert locator == {"uptime": "00:00:07", "state": "down", "priority": 255}


def test_filter_scopes(runtime: Muninn) -> None:
    """Retain the same RLOC in two VRFs with different counts and origins."""
    command = "show lisp instance-id 101 decapsulation filter"
    red = _capture(command)
    blue = (
        red.replace("red", "blue")
        .replace("1 entries", "- entries")
        .replace("Config", "--")
    )
    tables = runtime.parse("iosxe", command, red + "\n" + blue)["instances"]["101"]
    assert tables["red"]["entries"] == 1
    assert tables["blue"]["source_rlocs"]["100:33:33::33"] == []
    assert "entries" not in tables["blue"]


def test_dynamic_detail(runtime: Muninn) -> None:
    """Separate repeated headings and omit empty interface and flag values."""
    command = "show lisp locator-table default instance-id 4100 dynamic-eid detail"
    red = _capture(command).split("\n", 1)[1]
    blue = (
        red.replace('"red"', '"blue"')
        .replace("Vlan101", "")
        .replace("do not register, no-roam", "-")
    )
    vrfs = runtime.parse("iosxe", command, red + "\n" + blue)["routers"]["0"]["4100"][
        "vrfs"
    ]
    assert set(vrfs) == {"red", "blue"}
    row = vrfs["blue"]["192_168_1_0"]["discoveries"]["192.168.1.1"]
    assert "interface" not in row and "flags" not in row


def test_sparse_summary(runtime: Muninn) -> None:
    """A wrapped name or missing fields must not shift timers."""
    command = "show lisp locator-table default instance-id 4100 dynamic-eid summary"
    name = "long-dynamic-eid-name-wrapped"
    output = _capture(command).replace("192_168_1_0", name + "\n" + " " * 11)
    output = output.replace("Vl101", "     ").replace("never     0", "never")
    names = runtime.parse("iosxe", command, output)["routers"]["0"]["4100"]["vrfs"][
        "red"
    ]
    assert names[name]["192.168.1.1"] == {"uptime": "02:48:39", "last_packet": "never"}


def test_cache_placeholders(runtime: Muninn) -> None:
    """Preserve locator history when the cache has unavailable counters."""
    command = "show lisp instance-id 1031 ethernet map-cache aabb.cc00.ca00"
    output = (
        _capture(command)
        .replace("1 entries", "N/A entries")
        .replace("Vlan 101", "Vlan -")
    )
    output = output.replace("10/50", "N/A").replace("1ms", "--")
    output = output.replace("never/never", "never/N/A")
    result = runtime.parse(
        "iosxe",
        command.replace("show", "sh"),
        output + "\n" + output.replace("IID 1031", "IID 1032"),
    )
    assert set(result["routers"]["0"]) == {"1031", "1032"}
    cache = result["routers"]["0"]["1031"]["address_families"]["MAC"]
    assert "entries" not in cache and "vlan" not in cache
    row = cache["prefixes"]["aabb.cc00.ca00/48"]["locators"]["11.11.11.11"]
    assert row["last_rloc_probe_sent"] == "00:00:08"
    assert row["last_priority_change"] == "never" and "last_weight_change" not in row
    assert not {"priority", "weight", "rtt_ms"}.intersection(row)


def test_publication_columns(runtime: Muninn) -> None:
    """An Encap-IID can follow a blank locator or be absent."""
    command = "show lisp instance-id 101 ethernet publication"
    output = _capture(command).replace("total 2", "total -")
    output = output.replace("11.11.11.11     -", "                77").replace(
        "22.22.22.22     -", "22.22.22.22"
    )
    table = runtime.parse("iosxe", command, output)["publication"]
    assert "entries_total" not in table
    entries = table["publishers"]["100.100.100.100"]
    assert entries["aabb.cc00.c901/48"] == {
        "last_published": "15:52:51",
        "encap_iid": 77,
    }
    assert entries["aabb.cc00.d101/48"]["locator"] == "22.22.22.22"


def test_publication_locator(runtime: Muninn) -> None:
    """A missing state must not consume the Encap-IID."""
    command = "show lisp instance-id 101 ethernet publication aabb.cc00.c901/48"
    output = _capture(command).replace("10/10   up        -", "--                77")
    publishers = runtime.parse("iosxe", command, output)["prefixes"][
        "aabb.cc00.c901/48"
    ]["publishers"]
    assert publishers["100.100.100.100:4342"]["locators"]["11.11.11.11"] == {
        "encap_iid": 77
    }


def test_publisher_blank_columns(runtime: Muninn) -> None:
    """A full-width publisher can have a blank type or trailing state."""
    command = "show lisp 0 instance-id 101 ethernet publisher"
    address = "2001:abcd:aaaa:bbbb:cccc:dddd:eeee:ffff"
    output = _capture(command).replace("100.100.100.100".ljust(40), address.ljust(40))
    output = output.replace(
        "T                Established", "                 Established"
    ).replace("L                Off", "L")
    publishers = runtime.parse("iosxe", command, output)["publishers"]
    assert publishers[address] == {
        "state": "Reachable",
        "session": "Up",
        "pubsub_state": "Established",
    }
    assert "pubsub_state" not in publishers["23.23.23.23"]


def test_site_boundaries(runtime: Muninn) -> None:
    """Distinguish continuations from new sites without registrants."""
    command = "show lisp instance-id 101 ethernet server"
    output = _capture(command).replace("Shire", "site-name-that-wraps\n     ")
    output = output.replace("yes#   11.11.11.11:65042", "yes*#  11.11.11.11:65042")
    extra = (
        output.splitlines()[-1]
        .replace(" " * 15, "New".ljust(15), 1)
        .replace("11.11.11.11:65042", " " * 17)
    )
    sites = runtime.parse("iosxe", command, output + "\n" + extra)["instances"]["101"]
    row = sites["New"]["aabb.cc00.c901/48"]
    assert "who_last_registered" not in row
    assert (
        row["up"] == "yes"
        and row["reliable_transport"]
        and row["locators_down_or_unreachable"]
    )
    assert "aabb.cc00.c901/48" in sites["site-name-that-wraps"]


def test_binding_instances(runtime: Muninn) -> None:
    """A host in two adjacent instance tables belongs to both."""
    command = "show lisp instance-id * ethernet server address-resolution"
    block = (
        _capture(command)
        .split("Address-resolution data for router lisp 0 instance-id 101")[1]
        .split("===")[0]
    )
    first = "Address-resolution data for router lisp 0 instance-id 101" + block
    result = runtime.parse(
        "iosxe", command, first + first.replace("instance-id 101", "instance-id 102")
    )
    assert set(result["routers"]["0"]) == {"101", "102"}
    with pytest.raises(ParseError, match="bad row"):
        runtime.parse("iosxe", command, first + "bad row")


def test_unset_map_server(runtime: Muninn) -> None:
    """Omit a two-word placeholder while retaining a subsequent server."""
    command = "show lisp instance-id 4100 dynamic-eid"
    output = _capture(command).replace(
        "Map-Server(s): 1.1.1.1", "Map-Server(s): not set"
    )
    table = runtime.parse("iosxe", command, output)["routers"]["0"]["4100"]
    assert table["vrfs"]["red"]["test"]["map_servers"] == ["2.2.2.2"]


def test_full_name_columns(runtime: Muninn) -> None:
    """Read names that reach the next column without a space."""
    command = "show lisp eid-table vlan 101 dynamic-eid summary"
    name = "Auto-L2-group-101-001"
    output = _capture(command).replace("Auto-L2-group-101    ", name)
    table = runtime.parse("iosxe", command, output)["routers"]["0"]["101"]
    assert "aabb.cc00.c901" in table["dynamic_eids"][name]
    command = "show lisp instance-id 101 ethernet server"
    output = _capture(command).replace("Shire          ", "Shire0123456789")
    assert (
        "Shire0123456789" in runtime.parse("iosxe", command, output)["instances"]["101"]
    )


def test_wrapped_publisher(runtime: Muninn) -> None:
    """Read a wrapped address without consuming the next publisher."""
    command = "show lisp 0 instance-id 101 ethernet publisher"
    output = _capture(command).replace("44.44.44.44", "2001:db8::44\n" + " " * 11)
    publishers = runtime.parse("iosxe", command, output)["publishers"]
    assert publishers["2001:db8::44"]["session"] == "Up"
    with pytest.raises(ParseError, match="Incomplete"):
        runtime.parse("iosxe", command, output + "\n2001:db8::45")


def test_invalid_publisher_identifier(runtime: Muninn) -> None:
    """A word made of hex letters is not a publisher endpoint or EID."""
    command = "show lisp instance-id 101 ethernet publication aabb.cc00.c901/48"
    output = _capture(command).replace("44.44.44.44:4342", "bad")
    with pytest.raises(ParseError, match="Publisher bad"):
        runtime.parse("iosxe", command, output)
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command.replace("aabb.cc00.c901/48", "bad"), output)
