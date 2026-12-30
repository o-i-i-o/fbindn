#!/usr/bin/env python3
"""Lightweight DNS query tool (stdlib only) used as a fallback when `dig` is unavailable.
Usage: dig_query.py [@server] <name> [RTYPE] [+short]
"""
import socket
import struct
import sys
import random

TYPE_MAP = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
    "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257, "ANY": 255,
    "SPF": 99, "DNAME": 39, "DS": 43, "DNSKEY": 48, "NAPTR": 35,
    "SSHFP": 44, "TLSA": 52, "SVCB": 64, "HTTPS": 65,
}
REV_TYPE = {v: k for k, v in TYPE_MAP.items()}


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def decode_name(data, offset):
    labels = []
    jumped = False
    end = offset
    seen = 0
    while True:
        seen += 1
        if seen > 128 or offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = ptr
            continue
        labels.append(data[offset + 1:offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length
    return ".".join(labels), end


def parse_rdata(rtype, rdata):
    if rtype == 1 and len(rdata) == 4:  # A
        return socket.inet_ntoa(rdata)
    if rtype == 28 and len(rdata) == 16:  # AAAA
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12, 39):  # NS, CNAME, PTR, DNAME
        name, _ = decode_name(rdata, 0)
        return name
    if rtype == 15 and len(rdata) >= 3:  # MX
        pref = struct.unpack("!H", rdata[:2])[0]
        name, _ = decode_name(rdata, 2)
        return f"{pref} {name}"
    if rtype == 33 and len(rdata) >= 7:  # SRV
        pr, wt, port = struct.unpack("!HHH", rdata[:6])
        name, _ = decode_name(rdata, 6)
        return f"{pr} {wt} {port} {name}"
    if rtype == 16:  # TXT / SPF
        chunks = []
        i = 0
        while i < len(rdata):
            ln = rdata[i]
            chunks.append(rdata[i + 1:i + 1 + ln].decode("utf-8", "replace"))
            i += 1 + ln
        return '"' + '" "'.join(chunks) + '"'
    if rtype == 6:  # SOA
        mname, o = decode_name(rdata, 0)
        rname, o = decode_name(rdata, o)
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", rdata[o:o + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == 257 and len(rdata) >= 2:  # CAA
        flags = rdata[0]
        tag_len = rdata[1]
        tag = rdata[2:2 + tag_len].decode("ascii", "replace")
        val = rdata[2 + tag_len:].decode("utf-8", "replace")
        return f'{flags} {tag} "{val}"'
    return rdata.hex() or "<empty>"


def query(server, name, rtype, short=False):
    qtype = TYPE_MAP.get(rtype.upper(), 255)
    tid = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack("!HH", qtype, 1)
    packet = header + question

    try:
        infos = socket.getaddrinfo(server, 53, socket.AF_UNSPEC, socket.SOCK_DGRAM)
    except socket.gaierror as e:
        return f";; getaddrinfo failed for {server}: {e}", 1
    af, socktype, proto, _, addr = infos[0]
    sock = socket.socket(af, socktype, proto)
    sock.settimeout(3)
    try:
        sock.sendto(packet, addr)
        resp, _ = sock.recvfrom(4096)
    except socket.timeout:
        return f";; connection timed out; no servers could be reached ({server})", 1
    finally:
        sock.close()

    if len(resp) < 12:
        return ";; truncated response", 1
    _id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp[:12])
    rcode = flags & 0x000F
    offset = 12
    qname, offset = decode_name(resp, offset)
    offset += 4
    rcode_name = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
                  4: "NOTIMP", 5: "REFUSED"}.get(rcode, str(rcode))

    if short:
        lines = []
        for _ in range(an):
            rr_name, offset = decode_name(resp, offset)
            rr_type, rr_class, ttl, rdlen = struct.unpack("!HHIH", resp[offset:offset + 10])
            offset += 10
            rdata = resp[offset:offset + rdlen]
            offset += rdlen
            if rtype.upper() == "ANY" or rr_type == qtype:
                lines.append(parse_rdata(rr_type, rdata))
        return "\n".join(lines), 0

    out = [
        f";; <<>> dig_query <<>> @{server} {name} {rtype.upper()}",
        f";; ->>> HEADER <<- opcode: QUERY, status: {rcode_name}, id: {tid}",
        f";; flags: {'qr' if flags & 0x8000 else ''} {'rd' if flags & 0x0100 else ''} {'ra' if flags & 0x0080 else ''}",
        f";; QUESTION: 1, ANSWER: {an}, AUTHORITY: {ns}, ADDITIONAL: {ar}",
        "",
        ";; QUESTION SECTION:",
        f";{qname}.\t\tIN\t{REV_TYPE.get(qtype, 'TYPE' + str(qtype))}",
        "",
    ]
    if an:
        out.append(";; ANSWER SECTION:")
        for _ in range(an):
            rr_name, offset = decode_name(resp, offset)
            rr_type, rr_class, ttl, rdlen = struct.unpack("!HHIH", resp[offset:offset + 10])
            offset += 10
            rdata = resp[offset:offset + rdlen]
            offset += rdlen
            out.append(f"{rr_name}.\t{ttl}\tIN\t{REV_TYPE.get(rr_type, 'TYPE' + str(rr_type))}\t{parse_rdata(rr_type, rdata)}")
        out.append("")
    if ns:
        out.append(";; AUTHORITY SECTION:")
        for _ in range(ns):
            rr_name, offset = decode_name(resp, offset)
            rr_type, rr_class, ttl, rdlen = struct.unpack("!HHIH", resp[offset:offset + 10])
            offset += 10
            rdata = resp[offset:offset + rdlen]
            offset += rdlen
            out.append(f"{rr_name}.\t{ttl}\tIN\t{REV_TYPE.get(rr_type, 'TYPE' + str(rr_type))}\t{parse_rdata(rr_type, rdata)}")
        out.append("")
    out.append(f";; Query time: <1 msec")
    out.append(f";; SERVER: {server}#53")
    return "\n".join(out), 0


def main():
    args = sys.argv[1:]
    server = "127.0.0.1"
    short = False
    if args and args[0].startswith("@"):
        server = args.pop(0)[1:]
    if "+short" in args:
        args.remove("+short")
        short = True
    if not args:
        print("usage: dig_query.py [@server] <name> [RTYPE] [+short]", file=sys.stderr)
        sys.exit(2)
    name = args[0]
    rtype = args[1] if len(args) > 1 else "A"
    text, code = query(server, name, rtype, short)
    print(text)
    sys.exit(code)


if __name__ == "__main__":
    main()
