#!/usr/bin/env python3
"""Minimal DNS AXFR (full zone transfer) client using only the Python standard library.
Usage: axfr_query.py --server 127.0.0.1 --zone example.com
"""
import argparse
import base64
import ipaddress
import socket
import struct
import sys

QTYPE_AXFR = 252
CLASS_IN = 1

TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 39: "DNAME", 46: "RRSIG",
    47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 51: "NSEC3PARAM",
    99: "SPF", 257: "CAA", 41: "OPT",
}
RCODE_NAMES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH",
}


def encode_name(name):
    name = name.strip().rstrip(".")
    if not name or name == "@":
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("ascii")
        if len(raw) > 63:
            raise ValueError("Label too long: " + label)
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_name(data, offset, depth=0):
    """Decode (possibly compressed) DNS domain name; return (name, next_offset)."""
    if depth > 20:
        raise ValueError("Compression pointer loop")
    labels = []
    jumped = False
    original_next = None
    pos = offset
    while True:
        if pos >= len(data):
            raise ValueError("Truncated name")
        length = data[pos]
        if length == 0:
            pos += 1
            if not jumped:
                original_next = pos
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(data):
                raise ValueError("Truncated pointer")
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if not jumped:
                original_next = pos + 2
            jumped = True
            pos = ptr
            continue
        if length & 0xC0:
            raise ValueError("Bad label type")
        pos += 1
        labels.append(data[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels) or "@", (original_next if jumped else pos)


def parse_rdata(rtype, rdata, data, offset):
    """Return human-readable RDATA string."""
    try:
        if rtype == 1 and len(rdata) == 4:
            return str(ipaddress.IPv4Address(rdata))
        if rtype == 28 and len(rdata) == 16:
            return str(ipaddress.IPv6Address(rdata))
        if rtype in (2, 5, 12, 39):
            name, _ = decode_name(rdata, 0)
            return name
        if rtype == 6:  # SOA
            mname, p = decode_name(rdata, 0)
            rname, p = decode_name(rdata, p)
            if p + 20 <= len(rdata):
                serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", rdata[p:p + 20])
                return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
        if rtype == 15 and len(rdata) >= 3:  # MX
            pref = struct.unpack("!H", rdata[:2])[0]
            exch, _ = decode_name(rdata, 2)
            return f"{pref} {exch}"
        if rtype in (16, 99):  # TXT / SPF
            parts = []
            p = 0
            while p < len(rdata):
                n = rdata[p]
                p += 1
                parts.append(rdata[p:p + n].decode("utf-8", errors="replace"))
                p += n
            return " ".join('"' + s.replace('"', '\\"') + '"' for s in parts)
        if rtype == 33 and len(rdata) >= 7:  # SRV
            prio, weight, port = struct.unpack("!HHH", rdata[:6])
            target, _ = decode_name(rdata, 6)
            return f"{prio} {weight} {port} {target}"
        if rtype == 257 and len(rdata) >= 2:  # CAA
            flag = rdata[0]
            tlen = rdata[1]
            tag = rdata[2:2 + tlen].decode("ascii", errors="replace")
            val = rdata[2 + tlen:].decode("utf-8", errors="replace")
            return f'{flag} {tag} "{val}"'
        if rtype == 48 and len(rdata) >= 4:  # DNSKEY
            flags, proto, alg = struct.unpack("!HBB", rdata[:4])
            key = base64.b64encode(rdata[4:]).decode("ascii")
            return f"{flags} {proto} {alg} {key}"
        if rtype == 46 and len(rdata) >= 18:  # RRSIG
            covered, alg, labels, orig_ttl, exp, inc, keytag = struct.unpack("!HBBIIIH", rdata[:18])
            signer, p = decode_name(rdata, 18)
            sig = base64.b64encode(rdata[p:]).decode("ascii")
            return f"{TYPE_NAMES.get(covered, covered)} {alg} {labels} {orig_ttl} {exp} {inc} {keytag} {signer} {sig}"
        if rtype in (47, 50):  # NSEC / NSEC3
            if rtype == 47:
                nxt, _ = decode_name(rdata, 0)
                return f"{nxt} (types bitmap)"
            return "(NSEC3 data)"
        if rtype == 51:
            return "(NSEC3PARAM)"
    except Exception:
        pass
    return "\\# " + " ".join(f"{b:02x}" for b in rdata)


def parse_message(data):
    """Parse a DNS message; return (rcode, ancount, [(name, ttl, rtype, rdata_str)])."""
    if len(data) < 12:
        raise ValueError("DNS message too short")
    _id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0x000F
    pos = 12
    for _ in range(qdcount):
        _, pos = decode_name(data, pos)
        pos += 4
    records = []
    for _ in range(ancount + nscount + arcount):
        name, pos = decode_name(data, pos)
        if pos + 10 > len(data):
            raise ValueError("Truncated RR header")
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[pos:pos + 10])
        pos += 10
        if pos + rdlength > len(data):
            raise ValueError("Truncated RR data")
        rdata = data[pos:pos + rdlength]
        pos += rdlength
        records.append((name, ttl, rclass, rtype, rdata))
    return rcode, ancount, records


def recv_dns_tcp(sock):
    header = b""
    while len(header) < 2:
        chunk = sock.recv(2 - len(header))
        if not chunk:
            return None
        header += chunk
    length = struct.unpack("!H", header)[0]
    buf = b""
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="127.0.0.1")
    ap.add_argument("--zone", required=True)
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--timeout", type=float, default=8.0)
    args = ap.parse_args()

    zone = args.zone.strip().rstrip(".")
    if not zone:
        print("Error: empty zone name", file=sys.stderr)
        return 2

    query = struct.pack("!HHHHHH", 0x1A2B, 0x0000, 1, 0, 0, 0)
    query += encode_name(zone) + struct.pack("!HH", QTYPE_AXFR, CLASS_IN)

    try:
        sock = socket.create_connection((args.server, args.port), timeout=args.timeout)
        sock.settimeout(args.timeout)
        sock.sendall(struct.pack("!H", len(query)) + query)
    except Exception as exc:
        print(f"Error: cannot connect to {args.server}:{args.port}: {exc}", file=sys.stderr)
        return 1

    total = 0
    messages = 0
    soa_seen = 0
    try:
        while True:
            msg = recv_dns_tcp(sock)
            if msg is None:
                break
            messages += 1
            rcode, ancount, records = parse_message(msg)
            if rcode != 0:
                rname = RCODE_NAMES.get(rcode, str(rcode))
                hint = ""
                if rcode in (5, 9):
                    hint = "\n提示：服务器拒绝区域传送，请检查 named.conf 中该 zone 的 allow-transfer 设置（或配置 TSIG key）。"
                print(f"Error: AXFR refused with rcode {rname} ({rcode}).{hint}", file=sys.stderr)
                return 1
            for name, ttl, rclass, rtype, rdata in records:
                total += 1
                if rtype == 6:
                    soa_seen += 1
                tname = TYPE_NAMES.get(rtype, str(rtype))
                rdata_str = parse_rdata(rtype, rdata, msg, 0)
                print(f"{name:<40} {ttl:>8} IN {tname:<8} {rdata_str}")
            if messages > 500:
                print("Warning: too many messages, stopped", file=sys.stderr)
                break
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        sock.close()

    if total == 0:
        print("(empty transfer: no records returned)")
    else:
        print(f";; AXFR transfer complete: {total} records, {messages} messages, {soa_seen} SOA")
    return 0


if __name__ == "__main__":
    sys.exit(main())
