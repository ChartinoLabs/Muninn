"""Check optional values using individual sections from NX-OS captures."""

from pathlib import Path

from muninn import Muninn


def _capture(command: str) -> str:
    root = Path(__file__).parent / "nxos" / command.replace(" ", "_")
    return next(root.glob("001_*/input.txt")).read_text()


def test_vrf_limits(runtime: Muninn) -> None:
    """A VRF header alone reports neither of the two zero limits."""
    cmd = "show vrf detail"
    header = _capture(cmd).splitlines()[0]
    result = runtime.parse("nxos", cmd, header)
    (entry,) = result["vrfs"].values()
    assert "max_routes" not in entry
    assert "mid_threshold" not in entry


def test_clause_headings(runtime: Muninn) -> None:
    """Only the printed clause heading establishes an empty list."""
    cmd = "show route-map"
    result = runtime.parse("nxos", cmd, "\n".join(_capture(cmd).splitlines()[:2]))
    entry = result["route_maps"]["RM-TEST-OUT"]["sequences"]["10"]
    assert entry["match_clauses"] == []
    assert "set_clauses" not in entry


def test_cpu_summary(runtime: Muninn) -> None:
    """Distinguish a summary alone from a table with no rows."""
    cmd = "show processes cpu"
    lines = _capture(cmd).splitlines()
    assert "processes" not in runtime.parse("nxos", cmd, lines[0])
    assert runtime.parse("nxos", cmd, "\n".join(lines[:2]))["processes"] == {}


def test_module_columns(runtime: Muninn) -> None:
    """A missing port column must not turn into the supervisor's printed zero."""
    cmd = "show module"
    lines = _capture(cmd).splitlines()
    number = lines[2].split()[0]
    data = "\n".join([*lines[:2], number])
    assert runtime.parse("nxos", cmd, data)["modules"][number] == {
        "module_number": int(number)
    }


def test_bgp_references(runtime: Muninn) -> None:
    """Reference counts alone do not supply lists or member rows."""
    cmd = "show bgp internal vrf BLUE route-target"
    lines = _capture(cmd).splitlines()
    result = runtime.parse("nxos", cmd, "\n".join(lines[:4]))
    target = result["route_targets"]["RT"]["65001:900"]
    assert "exports" not in target
    assert "members" not in target["imports"]["BGP_AF_IPv4_UNICAST"]


def test_version_without_plugins(runtime: Muninn) -> None:
    """Omit plugins if the capture ends before their heading."""
    cmd = "show version"
    software, heading, _ = _capture(cmd).partition("\nplugin\n")
    assert heading
    assert "plugins" not in runtime.parse("nxos", cmd, software)


def test_route_process(runtime: Muninn) -> None:
    """A separator alone supplies no protocol process name."""
    cmd = "show ip route"
    prefix, separator, _ = _capture(cmd).partition("ospf-")
    assert separator
    result = runtime.parse("nxos", cmd, prefix + separator)
    route = result["vrfs"]["ndi-fabric"]["routes"]["10.10.0.21/32"]
    (hop,) = route["next_hops"]
    assert hop["protocol"] == "ospf"
    assert "process" not in hop


def test_ospf_neighbor_table(runtime: Muninn) -> None:
    """Only the column headings establish a table after a positive count."""
    cmd = "show ip ospf neighbor"
    lines = _capture(cmd).splitlines()
    for length, expected in (
        (1, {}),
        (2, {"total_neighbors": 3}),
        (3, {"total_neighbors": 3, "neighbors": {}}),
    ):
        result = runtime.parse("nxos", cmd, "\n".join(lines[:length]))
        process = result["vrfs"]["default"]["processes"]["DC_UNDERLAY"]
        assert process == expected
