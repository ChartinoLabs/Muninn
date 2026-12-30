"""Check FED ACL variants and failure modes using captured rows."""

from pathlib import Path

import pytest

from muninn import Muninn
from muninn.exceptions import ParseError, ParserNotFoundError

_FED = "show platform software fed "
_BIND = "switch active acl bind db summary"
_SUMMARY = "switch active acl info db summary"
_SDK = "switch 4 acl info sdk detail"
_PARALLEL = "switch active acl man parallel-key-profile egress all"


def _capture(command: str, case: str) -> str:
    directory = (_FED + command).replace(" ", "_")
    return (
        Path(__file__).parent / "iosxe" / directory / case / "input.txt"
    ).read_text()


def test_binding_status(runtime: Muninn) -> None:
    """Keep unfamiliar statuses and omit unavailable ones."""
    text = _capture(_BIND, "001_protocols")
    text = text.replace("Success", "Pending allocation", 1).replace("Success", "-")
    result = runtime.parse("iosxe", _FED + "standby acl bind db summary", text)
    ports = result["interfaces"]
    assert ports["GigabitEthernet2/0/31"]["Ingress"]["Pacl"]["IPv4"] == {
        "cg_id": "10",
        "status": "Pending allocation",
    }
    assert ports["Vlan50"]["Egress"]["Racl"]["IPv6"] == {"cg_id": "43"}


@pytest.mark.parametrize(
    "extra", ["broken data row", "Gi2/0/31 Pacl IPv4 Ingress 10 Up"]
)
def test_binding_rejects_invalid_or_duplicate_rows(runtime: Muninn, extra: str) -> None:
    """A bad or repeated row must not disappear."""
    text = _capture(_BIND, "001_protocols")
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", _FED + _BIND, text + "\n" + extra)
    assert extra in str(exc.value)


def test_vacl_expansion(runtime: Muninn) -> None:
    """A class group can appear twice and one sequence can expand to three ACEs."""
    text = _capture("switch active acl info db detail", "001_vacl")
    command = _FED + "switch 3 acl info db feature vacl dir in cgid 2578 detail"
    groups = runtime.parse("iosxe", command, text)["class_groups"]["2578"]
    assert set(groups) == {"Ingress", "Egress"}
    matches = groups["Ingress"]["sequences"]["22"]
    assert [ace["key_mask"]["ipv4_dst"]["value"] for ace in matches] == [
        "0x28010102",
        "0xc0a80202",
        "0x00000000",
    ]


def test_sdk_mask_width(runtime: Muninn) -> None:
    """Mismatched masks fail even if later ACEs are valid."""
    command = "switch active acl bind sdk detail"
    text = _capture(command, "001_ports")
    mask = next(line for line in text.splitlines() if line.strip().startswith("M:"))
    text = text.replace(mask, "M: 0xff 0x1", 1)
    with pytest.raises(ParseError, match="M: 0xff 0x1"):
        runtime.parse("iosxe", _FED + command, text)


def test_sdk_selector(runtime: Muninn) -> None:
    """The feature and ASIC form selects the info parser exactly once."""
    text = _capture(_SDK, "001_mirror")
    command = _FED + "switch standby acl info sdk feature racl dir in detail asic 0"
    groups = runtime.parse("iosxe", command, text)["class_groups"]
    acl = groups["30"]["Ingress"]["acls"]["0x5B8"][0]
    action = acl["aces"][0]["result_action"]
    assert action["count"] == 6117
    assert action["punt"] is True and action["drop"] is False
    assert action["mirror"] is True
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", command + " | include ACL", text)


def test_sdk_action_placeholders(runtime: Muninn) -> None:
    """Omit unavailable flags without losing a reported negative or mirror handle."""
    text = _capture(_SDK, "001_mirror").replace("Punt: Y", "Punt: not set", 1)
    text = text.replace("Mir: Y", "Mir: --", 1)
    groups = runtime.parse("iosxe", _FED + _SDK, text)["class_groups"]
    action = groups["30"]["Ingress"]["acls"]["0x5B8"][0]["aces"][0]["result_action"]
    assert "punt" not in action and "mirror" not in action
    assert action["drop"] is False and action["mir_cum"] == "0x36d"


@pytest.mark.parametrize(
    ("command", "case", "original", "invalid"),
    [
        (_SUMMARY, "001_groups", "N          Y", "Yes          Y"),
        (_SUMMARY, "001_groups", "N          Y", "N          X"),
        ("switch active acl og-pcl", "001_lookups", "4    Y", "4    1"),
        (_SDK, "001_mirror", "Punt: Y", "Punt: True"),
        (_SDK, "001_mirror", "Drop: N", "Drop: n"),
        (_SDK, "001_mirror", "Mir: Y", "Mir: Auto"),
        ("switch active acl bind sdk detail", "001_ports", "Mirror: N", "Mirror: No"),
        (_PARALLEL, "001_formats", "Wide: False", "Wide: N"),
        (_PARALLEL, "001_formats", "RTF: True", "RTF: TRUE"),
    ],
)
def test_invalid_flags(
    runtime: Muninn, command: str, case: str, original: str, invalid: str
) -> None:
    """Reject tokens outside each flag's printed pair and identify the bad row."""
    text = _capture(command, case).replace(original, invalid, 1)
    with pytest.raises(ParseError) as exc:
        runtime.parse("iosxe", _FED + command, text)
    assert invalid in str(exc.value)


@pytest.mark.parametrize(
    "selector",
    [
        "switch active acl bind sdk feature racl dir in cgid 1 detail",
        "switch active acl bind sdk feature racl dir in detail asic 0",
        "switch active acl info sdk if-id 0x456 detail",
        "switch active acl manager acl-group iif_id 1",
    ],
)
def test_unproven_selectors(runtime: Muninn, selector: str) -> None:
    """Do not combine unrelated selectors from the SDK and manager captures."""
    with pytest.raises(ParserNotFoundError):
        runtime.parse("iosxe", _FED + selector, _capture(_BIND, "001_protocols"))


def test_summary_columns(runtime: Muninn) -> None:
    """A blank feature or ingress column cannot take its neighbor's value."""
    text = _capture(_SUMMARY, "001_groups")
    text = text.replace("acl-2".ljust(44) + "Racl", "test acl".ljust(48))
    text = text.replace("N          Y", "           Y")
    group = runtime.parse("iosxe", _FED + _SUMMARY, text)["class_groups"]["13"]
    assert group == dict(acl_name="test acl", num_aces=4, protocol="IPv4", egress=True)


def test_unreported_directions(runtime: Muninn) -> None:
    """A multiword placeholder and a blank leave both flags unreported."""
    text = _capture(_SUMMARY, "001_groups").replace("N          Y", "not set")
    group = runtime.parse("iosxe", _FED + _SUMMARY, text)["class_groups"]["13"]
    assert group == dict(acl_name="acl-2", feature="Racl", num_aces=4, protocol="IPv4")


@pytest.mark.parametrize("separator", ["", "\n"])
def test_full_columns(runtime: Muninn, separator: str) -> None:
    """Read names that fill the available space or wrap to another line."""
    text = _capture(_SUMMARY, "001_groups").replace(
        "acl-2".ljust(44), "v" * 44 + separator
    )
    group = runtime.parse("iosxe", _FED + _SUMMARY, text)["class_groups"]["13"]
    assert group["acl_name"] == "v" * 44
    assert group["feature"] == "Racl"
    text = (
        _capture(_BIND, "001_protocols")
        .replace("Gi2/0/31".ljust(16), "Port-channel1234" + separator)
        .replace("10           Success", "--           Idle")
    )
    port = runtime.parse("iosxe", _FED + _BIND, text)["interfaces"]["Port-channel1234"]
    assert port["Ingress"]["Pacl"]["IPv4"] == {"status": "Idle"}


def test_absent_binding_fields(runtime: Muninn) -> None:
    """An unavailable group still has a binding state."""
    command = "switch active acl bind db detail"
    text = (
        _capture(command, "001_bindings")
        .replace("pre-auth", "-")
        .replace(": 10\n", ": --\n")
    )
    ports = runtime.parse("iosxe", _FED + command, text)["interfaces"]
    binding = ports["GigabitEthernet2/0/31"]["Ingress"]["Pacl"]["IPv4"]
    assert "cg_name" not in binding and "cg_id" not in binding


def test_vmap_wrap(runtime: Muninn) -> None:
    """Keep the service VLAN when no translated VLANs are reported."""
    command = "switch active vmap all"
    text = (
        _capture(command, "001_translation")
        .replace("Po10", "TenGigabitEthernet1/0/1\n")
        .replace("4075", "")
    )
    ports = runtime.parse("iosxe", _FED + command, text)["interfaces"]
    assert ports["TenGigabitEthernet1/0/1"]["18"] == {"if_id": "1445", "type": "1-to-1"}


def test_lookup_gaps(runtime: Muninn) -> None:
    """Preserve right-aligned values next to empty fields."""
    command = "switch active acl og-pcl"
    text = (
        _capture(command, "001_lookups")
        .replace("1           4", "            4", 1)
        .replace("4    Y", "4", 1)
        .replace("4    Y", "4    N")
    )
    lookups = runtime.parse("iosxe", _FED + command, text)["lookups"]
    assert lookups["0x3f"]["in_hw"] is False
    lookup = lookups["0x3d"]
    assert lookup == {"protocol": "IPv4", "ref_count": 4, "bits_used": 1, "prefixes": 4}


def test_cell_gaps(runtime: Muninn) -> None:
    """Omit unset cell IDs and modes in both SGACL layouts."""
    command = "active acl sgacl cell all"
    text = _capture(command, "001_tags").replace("2610", "    ")
    cell = runtime.parse("iosxe", _FED + command, text)["cells"]["0"]["0"]
    assert cell == {"monitor_mode": 0, "acl_cg_id": "529"}
    command = "switch active acl sgacl cell 1011 1033"
    text = (
        _capture(command, "001_objects")
        .replace("mode: 0", "mode: --")
        .replace("2076", "-")
    )
    result = runtime.parse("iosxe", _FED + command, text)
    assert "monitor_mode" not in result
    assert result["asics"]["0"] == {"counter_oid": "2077"}


def test_usage_count(runtime: Muninn) -> None:
    """A missing count still identifies the ACL and direction."""
    command = "active acl usage"
    text = _capture(command, "001_directions").replace("2  \n", "-\n", 1)
    acls = runtime.parse("iosxe", _FED + command, text)["acls"]
    assert acls["test-acl"]["RACL"]["IPV4"] == {
        "Egress": {},
        "Ingress": {"entries_used": 2},
    }


def test_sdk_asic_scope(runtime: Muninn) -> None:
    """OIDs may be reused on a different ASIC."""
    command = "switch active acl info sdk detail"
    text = _capture(command, "002_asic")
    block = text[text.index("ACL (asic:") : text.index("Class Group Name: IPACLv6")]
    key = "Class Group Name: IPACLv6"
    with pytest.raises(ParseError, match="Duplicate ACL"):
        runtime.parse("iosxe", _FED + command, text.replace(key, block + key))
    block = (
        block.replace("asic: 0", "asic: 1")
        .replace("ACEs: 6", "ACEs: --")
        .replace("(0)", "(-)")
    )
    groups = runtime.parse("iosxe", _FED + command, text.replace(key, block + key))[
        "class_groups"
    ]
    first, second = groups["9"]["Egress"]["acls"]["0x1152"]
    assert first["asic"] == "0" and second["asic"] == "1"
    assert (
        "num_aces" not in second and "count" not in second["aces"][0]["result_action"]
    )


def test_mask_heading(runtime: Muninn) -> None:
    """Name the invalid heading even when the column count matches."""
    command = "switch active acl bind sdk detail"
    text = _capture(command, "001_ports").replace("proto", "garbage", 1)
    with pytest.raises(ParseError, match="garbage"):
        runtime.parse("iosxe", _FED + command, text)


def test_database_counters(runtime: Muninn) -> None:
    """Counter placeholders leave the rest of the ACE intact."""
    command = "switch active acl info db detail"
    text = _capture(command, "003_asics").replace("0x577 (0)", "0x577 (N/A)")
    groups = runtime.parse("iosxe", _FED + command, text)["class_groups"]
    assert groups["8"]["Ingress"]["sequences"]["10"][0]["counters"]["0"] == {
        "oid": "0x577"
    }
    command = "active acl info db detail"
    text = _capture(command, "001_legacy").replace(
        "Counter handle: 0x0", "Counter handle: --"
    )
    groups = runtime.parse("iosxe", _FED + command, text)["class_groups"]
    assert "counter_handle" not in groups["138"]["Ingress"]["sequences"]["1"][0]


def test_profile_placeholders(runtime: Muninn) -> None:
    """Fields and stage survive unavailable counts and flags."""
    command = "switch active acl man key-profile egress all"
    text = _capture(command, "001_formats").replace("fields: 13", "fields: -")
    profiles = runtime.parse("iosxe", _FED + command, text)["profiles"]
    entry = profiles["RACL"]["formats"]["IPV4"]
    assert "num_fields" not in entry and len(entry["fields"]) == 13
    text = (
        _capture(_PARALLEL, "001_formats")
        .replace("Prof: 2", "Prof: -")
        .replace("Wide: False", "Wide: -")
        .replace("RTF: True", "RTF: not set")
    )
    profiles = runtime.parse("iosxe", _FED + _PARALLEL, text)["profiles"]
    entry = profiles["RT"]["formats"]["ETH"]
    assert "num_key_profiles" not in entry and "wide" not in entry
    assert "rtf" not in entry and entry["stage"] == "TRANS"


def test_policy_placeholders(runtime: Muninn) -> None:
    """Unavailable MACs and counters do not hide the policy."""
    command = "active acl policy"
    text = (
        _capture(command, "001_instances")
        .replace("0000.0000.0000", "-")
        .replace("VMRs        : 4", "VMRs        : -")
        .replace("ACEs  : 5", "ACEs  : -")
    )
    port = runtime.parse("iosxe", _FED + command, text)["interfaces"][
        "TenGigabitEthernet1/0/1"
    ]
    assert "mac" not in port
    policy = port["policies"]["0x8c0000ad"]
    assert (
        "num_vmrs" not in policy["instance"] and "num_aces" not in policy["acls"]["1"]
    )


def test_group_handle(runtime: Muninn) -> None:
    """A missing handle is distinct from zero."""
    command = "active acl manager acl-group iif_id 1"
    text = _capture(command, "001_handles").replace("0x0", "-", 1)
    groups = runtime.parse("iosxe", _FED + command, text)["directions"]["Ingress"]["1"][
        "ETH"
    ]
    assert "ACCSEC" not in groups and groups["SRCGRD"] == "0x0"


@pytest.mark.parametrize(
    "missing", ["acl_name", "feature", "num_aces", "ingress", "egress"]
)
def test_long_summary_gaps(runtime: Muninn, missing: str) -> None:
    """A long name shifts all remaining columns together."""
    command = "switch active acl info db feature cgacl summary"
    text = _capture(command, "001_long_name")
    group = runtime.parse("iosxe", _FED + command, text)["class_groups"]["1040"]
    field = group.pop(missing)
    value = ("Y" if field else "N") if isinstance(field, bool) else str(field)
    header, line = text.rstrip().rsplit("\n", 1)
    pos = line.rindex(value)
    line = line[:pos] + " " * len(value) + line[pos + len(value) :]
    result = runtime.parse("iosxe", _FED + command, header + "\n" + line)
    assert result["class_groups"]["1040"] == group


def test_vmap_type_gap(runtime: Muninn) -> None:
    """A blank type must not shift the customer VLAN into the service VLAN."""
    command = "switch active vmap all"
    text = _capture(command, "001_translation").replace("1-to-1", "      ")
    ports = runtime.parse("iosxe", _FED + command, text)["interfaces"]
    assert ports["Port-channel10"] == {"18": {"if_id": "1445", "cvlans": ["4075"]}}


@pytest.mark.parametrize("cg_id", ["10", "  "])
def test_binding_alignment(runtime: Muninn, cg_id: str) -> None:
    """Only a missing ID permits a state at the status column to stand alone."""
    text = _capture(_BIND, "001_protocols")
    if cg_id.strip():
        text = text.replace("Gi2/0/31", "GigabitEthernet2/0/31")
    else:
        text = text.replace("10           Success", "             Success")
    ports = runtime.parse("iosxe", _FED + _BIND, text)["interfaces"]
    entry = ports["GigabitEthernet2/0/31"]["Ingress"]["Pacl"]["IPv4"]
    assert entry.get("cg_id") == (cg_id.strip() or None)
    assert entry["status"] == "Success"
