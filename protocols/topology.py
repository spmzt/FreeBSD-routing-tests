"""Address plan shared by the BIRD and FRR configurations."""

from dataclasses import dataclass
from ipaddress import ip_interface

NODES = {"core": 1, "transit1": 2, "transit2": 3, "edge1": 4, "edge2": 5}
ASN = {"core": 65000, "transit1": 65100, "transit2": 65100, "edge1": 65200,
       "edge2": 65200}
EDGES = ("edge1", "edge2")
# core -- transit1 -- edge1
#        \- transit2 -- edge2
LINKS = [("core", "transit1"), ("core", "transit2"),
         ("transit1", "edge1"), ("transit2", "edge2")]
OSPF_HOST = {4: "198.18.0.1", 6: "2001:db8:ff::1"}
BGP_HOST = {4: "198.18.1.1", 6: "2001:db8:100::1"}
MRT_HOST = {4: "198.18.2.1", 6: "2001:db8:101::1"}
MASK = {4: 32, 6: 128}


@dataclass(frozen=True)
class Link:
    peer: str
    index: int
    end: int

    @property
    def iface(self):
        return "to_" + self.peer

    def address(self, family, remote=False):
        end = 3 - self.end if remote else self.end
        if family == 4:
            return ip_interface(f"10.10.{self.index}.{end}/30")
        return ip_interface(f"2001:db8:{self.index}::{end}/64")


def links(node):
    for index, pair in enumerate(LINKS, start=1):
        if node in pair:
            side = pair.index(node)
            yield Link(pair[1 - side], index, side + 1)
