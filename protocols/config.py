"""Build standalone daemon configs for one router in the disposable lab."""

from topology import ASN, BGP_HOST, EDGES, MASK, NODES, links


def bird(node, ecmp, replay, fib=0):
    merge = "merge paths on;" if ecmp else ""
    config = [f"router id 10.255.0.{NODES[node]};", "log stderr all;",
              "protocol device { scan time 1; }",
              'protocol bfd { interface "to_*" { interval 300 ms; }; }']
    for af, version in [(4, 2), (6, 3)]:
        channel = f"ipv{af}"
        config.append(f"""
protocol kernel k{af} {{
    kernel table {fib};
    {channel} {{ import none; export where source ~ [RTS_OSPF, RTS_BGP]; }};
    scan time 1;
    {merge}
}}
protocol ospf v{version} ospf{af} {{
    {channel} {{ import all; export none; }};
    ecmp {"on" if ecmp else "off"};
    area 0 {{
        interface "to_*" {{ type ptp; hello 1; dead 40; bfd on; }};
        interface "ospf_lo" {{ stub; }};
    }};
}}""")
        if node in EDGES:
            config.append(f'protocol direct local{af} {{ {channel}; interface "bgp_lo"; }};')
        for leg in links(node):
            ip = leg.address(af).ip
            peer = leg.address(af, remote=True).ip
            config.append(f"""
protocol bgp {leg.peer}{af} {{
    local {ip} as {ASN[node]};
    neighbor {peer} as {ASN[leg.peer]};
    bfd on;
    {channel} {{ import all; export where source ~ [RTS_DEVICE, RTS_BGP];
        next hop self; }};
}}""")
        if replay and node in EDGES:
            ip = "192.0.2.2" if af == 4 else "2001:db8:feed::2"
            config.append(f"""
protocol bgp feed{af} {{
    direct;
    local {"192.0.2.1" if af == 4 else "2001:db8:feed::1"} as {ASN[node]};
    neighbor {ip} port 8055 as {ASN[node]};
    {channel} {{ gateway direct; import all; export none; }};
}}""")
    return "\n".join(config) + "\n"


def frr(node, ecmp, replay):
    base = f"hostname {node}\nlog stdout\n"
    rid = f"10.255.0.{NODES[node]}"
    configs = {"zebra": base, "bfdd": base + "bfd\n"}
    for af, daemon, cmd, proto in [(4, "ospfd", "ip ospf", "ospf"),
                                   (6, "ospf6d", "ipv6 ospf6", "ospf6")]:
        lines = [base]
        for leg in links(node):
            lines.extend([f"interface {leg.iface}", f" {cmd} area 0.0.0.0",
                          f" {cmd} network point-to-point", f" {cmd} hello-interval 1",
                          f" {cmd} dead-interval 40", f" {cmd} bfd", "exit"])
        if node in EDGES:
            lines.extend(["interface ospf_lo", f" {cmd} area 0.0.0.0", "exit"])
        lines.extend([f"router {proto}", f" {proto} router-id {rid}",
                      f" maximum-paths {2 if ecmp else 1}", "exit"])
        configs[daemon] = "\n".join(lines) + "\n"
    lines = [base, f"router bgp {ASN[node]}", f" bgp router-id {rid}",
             " no bgp default ipv4-unicast", " no bgp ebgp-requires-policy",
             " bgp bestpath compare-routerid"]
    for af in (4, 6):
        for leg in links(node):
            peer = leg.address(af, remote=True).ip
            lines.extend([f" neighbor {peer} remote-as {ASN[leg.peer]}",
                          f" neighbor {peer} bfd"])
        if replay and node in EDGES:
            ip = "192.0.2.2" if af == 4 else "2001:db8:feed::2"
            lines.extend([f" neighbor {ip} remote-as {ASN[node]}",
                          f" neighbor {ip} port 8055"])
    for af in (4, 6):
        lines.append(f" address-family ipv{af} unicast")
        lines.append(f"  maximum-paths {2 if ecmp else 1}")
        if node in EDGES:
            lines.append(f"  network {BGP_HOST[af]}/{MASK[af]}")
            if replay:
                ip = "192.0.2.2" if af == 4 else "2001:db8:feed::2"
                lines.extend([f"  neighbor {ip} activate",
                              f"  neighbor {ip} route-map NO_EXPORT_TO_FEED out"])
        for leg in links(node):
            peer = leg.address(af, remote=True).ip
            lines.extend([f"  neighbor {peer} activate", f"  neighbor {peer} next-hop-self"])
        lines.append(" exit-address-family")
    if replay and node in EDGES:
        lines.extend(["exit", "route-map NO_EXPORT_TO_FEED deny 10", "exit"])
    configs["bgpd"] = "\n".join(lines) + "\n"
    return configs


def gobgp(node):
    return f"""[global.config]
  as = {ASN[node]}
  router-id = "10.254.0.{NODES[node]}"
  port = 8055

# IPv4 MRT entries can carry their original IPv6 next hop in MP_REACH.
# Advertise the address of this feed on each of its two lab sessions.
[[policy-definitions]]
  name = "feed-next-hop"
  [[policy-definitions.statements]]
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
    [policy-definitions.statements.actions.bgp-actions]
      set-next-hop = "self"
""" + "".join(f"""
[[neighbors]]
  [neighbors.config]
    neighbor-address = "{ip}"
    peer-as = {ASN[node]}
  [neighbors.transport.config]
    passive-mode = true
  [neighbors.apply-policy.config]
    export-policy-list = ["feed-next-hop"]
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv{af}-unicast"
""" for af, ip in [(4, "192.0.2.1"), (6, "2001:db8:feed::1")])
