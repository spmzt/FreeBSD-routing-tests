"""Inventory TABLE_DUMP_V2 input and write the two test destinations (RFC 6396)."""

import ipaddress
import os
import random
import shutil
import struct

from topology import MRT_HOST


def record(subtype, data):
    return struct.pack("!IHHI", 1700000000, 13, subtype, len(data)) + data


def attribute(flags, code, data):
    return bytes([flags, code, len(data)]) + data


def write_fixture(path, source=None):
    addr = ipaddress.ip_address
    peer = (struct.pack("!IHHB", 1, 0, 1, 2) + addr("192.0.2.1").packed * 2
            + struct.pack("!I", 64496))
    with path.open("wb") as output:
        if source:
            with open(source, "rb") as stream:
                shutil.copyfileobj(stream, output, 1024 * 1024)
        output.write(record(1, peer))
        tail = bytearray()
        for af, subtype in [(4, 2), (6, 4)]:
            dst = addr(MRT_HOST[af])
            attrs = attribute(0x40, 1, b"\0")
            attrs += attribute(0x40, 2, struct.pack("!BBI", 2, 1, 64496))
            if af == 4:
                attrs += attribute(0x40, 3, addr("192.0.2.2").packed)
            else:
                # In a TABLE_DUMP_V2 RIB the MP_REACH payload is only
                # next-hop length plus next-hop, without AFI or NLRI.
                attrs += attribute(0x80, 14, bytes([16]) + addr("2001:db8:feed::2").packed)
            entry = struct.pack("!HIH", 0, 1700000000, len(attrs)) + attrs
            rib = struct.pack("!IB", 0, dst.max_prefixlen) + dst.packed
            tail.extend(record(subtype, rib + struct.pack("!H", 1) + entry))
        # The v3.25 CLI exits without waiting for the last streaming RPC.
        # Reannounce the two tail NLRIs so a lost final batch cannot omit
        # a unique route. The caller checks each sentinel and RIB count.
        for _ in range(2048):
            output.write(tail)


def records(stream):
    """Yield record headers and leave the stream at the start of each payload."""
    size = os.fstat(stream.fileno()).st_size
    while header := stream.read(12):
        if len(header) != 12:
            raise ValueError("Truncated MRT header")
        _, kind, subtype, length = struct.unpack("!IHHI", header)
        start = stream.tell()
        if start + length > size:
            raise ValueError("Truncated MRT record")
        yield kind, subtype, length, header
        stream.seek(start + length)


def unicast_prefix(stream, length, af):
    width = 4 if af == 4 else 16
    if length < 7:
        raise ValueError("Invalid unicast MRT record length")
    prefixlen = struct.unpack("!IB", stream.read(5))[1]
    nbytes = (prefixlen + 7) // 8
    if prefixlen > width * 8 or length < 7 + nbytes:
        raise ValueError("Invalid unicast MRT prefix length")
    # Ignore unused low bits in the last NLRI octet.
    value = int.from_bytes(stream.read(nbytes).ljust(width, b"\0"), "big")
    unused = width * 8 - prefixlen
    raw = ((value >> unused) << unused).to_bytes(width, "big")
    entries = struct.unpack("!H", stream.read(2))[0]
    return raw, prefixlen, entries


def subset(source, output, limit):
    """Keep the first limit distinct destinations in each AF and their peer tables."""
    selected = {4: set(), 6: set()}
    with open(source, "rb") as stream, output.open("xb") as dest:
        for kind, subtype, length, header in records(stream):
            if kind != 13 or subtype not in (1, 2, 4):
                continue
            start = stream.tell()
            if subtype != 1:
                af = 4 if subtype == 2 else 6
                raw, bits, entries = unicast_prefix(stream, length, af)
                keys = selected[af]
                key = (raw, bits)
                if not entries or (len(keys) == limit and key not in keys):
                    continue
                keys.add(key)
                stream.seek(start)
            dest.write(header)
            remaining = length
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError("Truncated MRT record during copy")
                dest.write(chunk)
                remaining -= len(chunk)
    if not all(selected.values()):
        raise ValueError("The MRT sample needs IPv4 and IPv6 unicast records")


def inventory(path):
    """Count distinct unicast NLRIs and choose reproducible public FIB probes."""
    rng = random.Random(0)
    seen = {4: set(), 6: set()}
    samples = {4: [], 6: []}
    eligible = {4: 0, 6: 0}
    markers = {af: ipaddress.ip_address(ip).packed for af, ip in MRT_HOST.items()}
    with open(path, "rb") as stream:
        for kind, subtype, length, _ in records(stream):
            if kind != 13 or subtype not in (2, 4):
                continue
            af = 4 if subtype == 2 else 6
            raw, prefixlen, entries = unicast_prefix(stream, length, af)
            key = (int.from_bytes(raw, "big") << 8) | prefixlen
            if not entries or key in seen[af]:
                continue
            if raw == markers[af] and prefixlen == len(raw) * 8:
                raise ValueError("Input RIB contains the test marker prefix")
            seen[af].add(key)
            network = ipaddress.ip_network((ipaddress.ip_address(raw), prefixlen))
            if prefixlen == 0 or not network.is_global:
                continue
            eligible[af] += 1
            if len(samples[af]) < 4:
                samples[af].append(str(network))
            else:
                slot = rng.randrange(eligible[af])
                if slot < 4:
                    samples[af][slot] = str(network)
    if not all(samples.values()):
        raise ValueError("Configured replay requires a global IPv4 and IPv6 unicast prefix")
    return {af: len(prefixes) for af, prefixes in seen.items()}, samples
