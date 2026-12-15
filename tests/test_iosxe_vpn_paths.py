"""VPNv6 paths captured on IOL 17.18.2, including a link-local next hop."""

from muninn import Muninn

OUTPUT = """\
For address family: VPNv6 Unicast

Route Distinguisher: 65001:10 (default for vrf BLUE)
BGP routing table entry for [65001:10]2001:DB8:10:1::/64, version 2
  Paths: (2 available, best #2, table BLUE)
  Advertised to update-groups:
     3          1
  Refresh Epoch 1
  65102
    2001:DB8:10::2 (FE80::A8BB:CCFF:FE00:4520) (via vrf BLUE) \
from 2001:DB8:10::2 (10.255.0.2)
      Origin IGP, localpref 100, valid, external
      Community: 65000:1
      Extended Community: RT:65000:10
      mpls labels in/out 18/nolabel
      rx pathid: 0, tx pathid: 0
      Updated on Dec 15 2026 02:38:28 UTC
  Refresh Epoch 1
  Local
    :: (via vrf BLUE) from 0.0.0.0 (10.255.0.1)
      Origin IGP, metric 21, localpref 111, weight 32768, valid, sourced, local, best
      Community: 65000:1
      Extended Community: RT:65000:10
      mpls labels in/out 18/nolabel
      rx pathid: 0, tx pathid: 0x0
      Updated on Dec 15 2026 02:37:20 UTC
BGP routing table entry for [65001:10]2001:DB8:10:2::/64, version 8
  Paths: (2 available, best #1, table BLUE)
  Advertised to update-groups:
     3
  Refresh Epoch 1
  Local, imported path from [65002:10]2001:DB8:10:2::/64 (global)
    ::FFFF:10.255.0.2 (metric 20) (via default) from 10.255.0.2 (10.255.0.2)
      Origin IGP, metric 22, localpref 112, valid, internal, best
      Community: 65000:2
      Extended Community: RT:65000:10
      mpls labels in/out nolabel/21
      rx pathid: 0, tx pathid: 0x0
      Updated on Dec 15 2026 02:38:28 UTC
  Refresh Epoch 1
  65102
    2001:DB8:10::2 (FE80::A8BB:CCFF:FE00:4520) (via vrf BLUE) \
from 2001:DB8:10::2 (10.255.0.2)
      Origin IGP, metric 22, localpref 100, valid, external
      Community: 65000:2
      Extended Community: RT:65000:10
      rx pathid: 0, tx pathid: 0
      Updated on Dec 15 2026 02:38:27 UTC
"""


def test_vpnv6_paths() -> None:
    """Preserve both alternatives for each VPN prefix."""
    result = Muninn().parse("ios-xe", "show bgp all detail", OUTPUT)
    family = result["address_families"]["VPNv6 Unicast"]
    routes = family["route_distinguishers"]["65001:10"]["routes"]
    assert len(routes) == 2
    for route in routes.values():
        assert len(route["paths"]) == route["paths_available"] == 2
    imported, external = routes["[65001:10]2001:DB8:10:2::/64"]["paths"]
    assert imported["imported_from_rd"] == "65002:10"
    assert imported["imported_from_prefix"] == "2001:DB8:10:2::/64"
    assert external["next_hop"] == "2001:DB8:10::2"
    assert external["via"] == "vrf BLUE"
