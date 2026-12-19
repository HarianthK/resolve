# Run: python test_resolve.py. The first check is offline; the second asks the real root servers.
import socket
import subprocess
import sys
import struct
import threading

import resolve

# A reply built by hand: question example.com A, one CNAME answer whose target reuses the
# question's name through a compression pointer, one MX and one TXT record.
question = b"\x07example\x03com\x00" + struct.pack("!HH", resolve.A, 1)
cname = b"\xc0\x0c" + struct.pack("!HHIH", resolve.CNAME, 1, 60, 6) + b"\x03www\xc0\x0c"  # www.example.com
mx = b"\xc0\x0c" + struct.pack("!HHIH", resolve.MX, 1, 60, 9) + struct.pack("!H", 10) + b"\x04mail\xc0\x0c"
txt = b"\xc0\x0c" + struct.pack("!HHIH", resolve.TXT, 1, 60, 8) + b"\x02hi\x04v=s1"
packet = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 3, 0, 0) + question + cname + mx + txt

reply = resolve.parse(packet)
assert reply["id"] == 0x1234 and reply["rcode"] == 0 and not reply["truncated"]
assert [r["type"] for r in reply["answers"]] == [resolve.CNAME, resolve.MX, resolve.TXT]
assert reply["answers"][0]["name"] == "example.com"
assert reply["answers"][0]["value"] == "www.example.com", reply["answers"][0]["value"]
assert reply["answers"][1]["value"] == "10 mail.example.com", reply["answers"][1]["value"]
assert reply["answers"][2]["value"] == "'hi' 'v=s1'", reply["answers"][2]["value"]
assert reply["answers"][2]["ttl"] == 60

# SRV by hand: priority 10, weight 60, port 5060, and a target whose "example.com" points back
# into the question (offset 22), so the name after the three numbers must follow the pointer.
srv_q = b"\x04_sip\x04_tcp\x07example\x03com\x00" + struct.pack("!HH", resolve.SRV, 1)
srv = b"\xc0\x0c" + struct.pack("!HHIH", resolve.SRV, 1, 300, 12) + struct.pack("!HHH", 10, 60, 5060) + b"\x03sip\xc0\x16"
got = resolve.parse(struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + srv_q + srv)["answers"][0]
assert got["type"] == resolve.SRV and got["value"] == "10 60 5060 sip.example.com", got["value"]

# A target of the root: "0 ." is a null MX (RFC 7505), as example.com has, and "0 0 0 ." an SRV
# saying no such service. Both were read as malformed, so every server's reply was thrown away.
mx_q = b"\x07example\x03com\x00" + struct.pack("!HH", resolve.MX, 1)
null_mx = b"\xc0\x0c" + struct.pack("!HHIH", resolve.MX, 1, 300, 3) + b"\x00\x00\x00"
got = resolve.parse(struct.pack("!HHHHHH", 9, 0x8180, 1, 1, 0, 0) + mx_q + null_mx)["answers"][0]
assert got["value"] == "0 ." and got["wire"] == b"\x00\x00\x00", got
no_srv = b"\xc0\x0c" + struct.pack("!HHIH", resolve.SRV, 1, 300, 7) + b"\x00" * 7
got = resolve.parse(struct.pack("!HHHHHH", 10, 0x8180, 1, 1, 0, 0) + srv_q + no_srv)["answers"][0]
assert got["value"] == "0 0 0 ." and got["wire"] == b"\x00" * 7, got
run = subprocess.run([sys.executable, resolve.__file__, "example.com", "MXX"], capture_output=True, text=True)
assert run.returncode == 1 and "MXX is not a record type" in run.stderr and not run.stdout, run  # was A records

# A type with no decoder is printed as RFC 3597 writes it, with TYPE and its number, not as Python bytes.
q99 = b"\x07example\x03com\x00" + struct.pack("!HH", 99, 1)
got = resolve.parse(struct.pack("!HHHHHH", 11, 0x8180, 1, 2, 0, 0) + q99
                    + b"\xc0\x0c" + struct.pack("!HHIH", 99, 1, 300, 4) + b"\x0a\x00\x00\x01"
                    + b"\xc0\x0c" + struct.pack("!HHIH", 99, 1, 300, 0))["answers"]
assert [r["value"] for r in got] == ["\\# 4 0A000001", "\\# 0"] and got[0]["wire"] == b"\x0a\x00\x00\x01", got
assert resolve.type_name(99) == "TYPE99" and resolve.type_name(resolve.MX) == "MX"
for bad in ("TYPE65536", "TYPE", "TYPE1x"):
    run = subprocess.run([sys.executable, resolve.__file__, "example.com", bad], capture_output=True, text=True)
    assert run.returncode == 1 and f"{bad} is not a record type" in run.stderr and not run.stdout, run

# Serving on a port already taken, or one past 65535, says so in one line instead of a traceback.
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as taken:
    taken.bind(("127.0.0.1", 0))
    for port in (str(taken.getsockname()[1]), "70000"):
        run = subprocess.run([sys.executable, resolve.__file__, "--serve", port], capture_output=True, text=True, timeout=10)
        assert run.returncode == 1 and run.stderr.startswith(f"resolve: cannot answer on port {port}") and "Traceback" not in run.stderr, run

# PTR by hand: 1.2.0.192.in-addr.arpa names host.example, so the value is a name, not bytes.
ptr_q = b"\x011\x012\x010\x03192\x07in-addr\x04arpa\x00" + struct.pack("!HH", resolve.PTR, 1)
ptr = b"\xc0\x0c" + struct.pack("!HHIH", resolve.PTR, 1, 60, 14) + b"\x04host\x07example\x00"
got = resolve.parse(struct.pack("!HHHHHH", 8, 0x8180, 1, 1, 0, 0) + ptr_q + ptr)["answers"][0]
assert got["value"] == "host.example", got["value"]

# CAA by hand: flags 0, the five-letter tag "issue", then the authority, 18 bytes in all.
caa_q = b"\x07example\x03com\x00" + struct.pack("!HH", resolve.CAA, 1)
caa = b"\xc0\x0c" + struct.pack("!HHIH", resolve.CAA, 1, 60, 18) + b"\x00\x05issue" + b"pki.goog" + b"abc"
got = resolve.parse(struct.pack("!HHHHHH", 9, 0x8180, 1, 1, 0, 0) + caa_q + caa)["answers"][0]
assert got["value"] == '0 issue "pki.googabc"', got["value"]

# NAPTR from RFC 3403 section 6.2, whose regexp has backslashes, and a SIP one whose name is mixed case.
naptr_q = b"\x07example\x03com\x00" + struct.pack("!HH", resolve.NAPTR, 1)
regexp = rb"!^urn:cid:.+@([^\.]+\.)(.*)$!\2!i"
cid = struct.pack("!HH", 100, 10) + b"\x00\x00" + bytes([len(regexp)]) + regexp + b"\x00"
sip = struct.pack("!HH", 20, 100) + b"\x01s\x07SIP+D2U\x00" + b"\x04_sip\x04_UDP\x07example\x00"
answers = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", resolve.NAPTR, 1, 60, len(r)) + r for r in (cid, sip))
got = resolve.parse(struct.pack("!HHHHHH", 12, 0x8180, 1, 2, 0, 0) + naptr_q + answers)["answers"]
assert [r["value"] for r in got] == ['100 10 "" "" "!^urn:cid:.+@([^\\\\.]+\\\\.)(.*)$!\\\\2!i" .',
                                     '20 100 "s" "SIP+D2U" "" _sip._UDP.example'], got
assert got[0]["wire"] == cid and got[1]["wire"] == sip.replace(b"_UDP", b"_udp"), got  # names lower-cased to be signed
short = b"\xc0\x0c" + struct.pack("!HHIH", resolve.NAPTR, 1, 60, 7) + struct.pack("!HH", 1, 1) + b"\x05abc"
try: resolve.parse(struct.pack("!HHHHHH", 13, 0x8180, 1, 1, 0, 0) + naptr_q + short); assert False, "short NAPTR taken"
except ValueError as e: assert "NAPTR string runs past" in str(e), e

# LOC as caida.org, ckdhr.com and alink.net serve it, read against dnspython; then bad and other versions.
loc_q = b"\x07example\x03com\x00" + struct.pack("!HH", resolve.LOC, 1)
loc = lambda hexes: resolve.parse(struct.pack("!HHHHHH", 14, 0x8180, 1, len(hexes), 0, 0) + loc_q + b"".join(
    b"\xc0\x0c" + struct.pack("!HHIH", resolve.LOC, 1, 60, len(bytes.fromhex(h))) + bytes.fromhex(h) for h in hexes))["answers"]
got = loc(["00331313870E59C866D7CC980098C04C", "00123513891704E870BF2E1400988CBC", "003333138805025065D0B5080098A238"])
assert [r["value"] for r in got] == ["32 53 1.000 N 117 14 25.000 W 107.00m 30m 10m 10m",
                                     "42 21 43.528 N 71 5 6.284 W -25.00m 1m 3000m 10m",
                                     "37 22 26.000 N 122 1 47.000 W 30.00m 30m 30m 10m"], got
# The equator and prime meridian at the base altitude, and sizes under a metre.
assert loc(["00101000" + "80000000" * 2 + "00989680"])[0]["value"] == "0 0 0.000 N 0 0 0.000 E 0.00m 0.01m 0.01m 0.00m"
assert loc(["01331313870E59C866D7CC980098C04C"])[0]["value"].startswith("\\# 16 0133"), "version 1 decoded as 0"
for bad, why in (("00A31313870E59C866D7CC980098C04C", "digit above 9"), ("00121313" + "FFFFFFFF" + "80000000" + "00989680", "past 90")):
    try: loc([bad]); assert False, bad
    except ValueError as e: assert why in str(e), e

# SSHFP and TLSA from the examples in their RFCs: 4255 section 3.3, a DSA key's SHA-1 fingerprint,
# and 6698 section 2.3, a CA certificate pinned by its SHA-256 hash.
for rtype, fixed, digest, want in (
        (44, b"\x02\x01", "123456789abcdef67890123456789abcdef67890", "2 1 123456789ABCDEF67890123456789ABCDEF67890"),
        (52, b"\x00\x00\x01", "d2abde240d7cd3ee6b4b28c54df034b97983a1d16e8a410e4561cb106618e971",
         "0 0 1 D2ABDE240D7CD3EE6B4B28C54DF034B97983A1D16E8A410E4561CB106618E971")):
    q = b"\x07example\x03com\x00" + struct.pack("!HH", rtype, 1)
    body = fixed + bytes.fromhex(digest)
    rec = b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(body)) + body
    got = resolve.parse(struct.pack("!HHHHHH", 11, 0x8180, 1, 1, 0, 0) + q + rec)["answers"][0]
    assert got["value"] == want and resolve.TYPE_NAMES[rtype] == {44: "SSHFP", 52: "TLSA"}[rtype], got["value"]

# DNSKEY and DS by hand: a key-signing key (flags 257, algorithm 13) and its digest in the parent.
key_q = b"\x07example\x03com\x00" + struct.pack("!HH", resolve.DNSKEY, 1)
key = b"\xc0\x0c" + struct.pack("!HHIH", resolve.DNSKEY, 1, 60, 7) + struct.pack("!HBB", 257, 3, 13) + b"key"
got = resolve.parse(struct.pack("!HHHHHH", 10, 0x8180, 1, 1, 0, 0) + key_q + key)["answers"][0]
assert got["value"] == "257 3 13 a2V5", got["value"]
ds_q = b"\x07example\x03com\x00" + struct.pack("!HH", resolve.DS, 1)
ds = b"\xc0\x0c" + struct.pack("!HHIH", resolve.DS, 1, 60, 7) + struct.pack("!HBB", 2371, 13, 2) + b"\xab\x01\xff"
got = resolve.parse(struct.pack("!HHHHHH", 11, 0x8180, 1, 1, 0, 0) + ds_q + ds)["answers"][0]
assert got["value"] == "2371 13 2 AB01FF", got["value"]

# The packet with the truncation bit set must say so, since that decides the TCP retry.
assert resolve.parse(struct.pack("!HHHHHH", 1, 0x8380, 0, 0, 0, 0))["truncated"]

# The cache, offline: a scripted network that counts every packet, and a clock that jumps.
# The root refers .com, .com refers example.com, and example.com answers with a 300s TTL.
ROOT_IPS = set(resolve.ROOTS.values())
packets = []


def fake_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    packets.append(server)
    ns = lambda zone, host, ttl: {"name": zone, "type": resolve.NS, "ttl": ttl, "value": host}
    glue = lambda host, ip: {"name": host, "type": resolve.A, "ttl": 172800, "value": ip}
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    if server in ROOT_IPS:
        return dict(empty, authority=[ns("com", "a.gtld", 172800)], additional=[glue("a.gtld", "10.0.0.1")])
    if server == "10.0.0.1":
        return dict(empty, authority=[ns("example.com", "ns.example.com", 3600)],
                    additional=[glue("ns.example.com", "10.0.0.2")])
    assert server == "10.0.0.2", server
    return dict(empty, answers=[{"name": name, "type": resolve.A, "ttl": 300, "value": "93.184.216.34"}])


now = [1000.0]
real_ask, real_clock = resolve.ask, resolve.clock
resolve.ask, resolve.clock = fake_ask, (lambda: now[0])
resolve.answers.clear()
resolve.known.clear()
resolve.known[""] = (float("inf"), list(ROOT_IPS))
try:
    def lookup():
        packets.clear()
        return resolve.resolve("example.com")

    first = lookup()
    assert first[0]["value"] == "93.184.216.34" and len(packets) == 3, packets
    # Asked again at once: no packets, and the answer shows the time it has left.
    now[0] += 100
    again = lookup()
    assert packets == [], packets
    assert again[0]["ttl"] == 200, again
    # The answer has expired but example.com's name servers have not: one packet, to them.
    now[0] += 250
    lookup()
    assert packets == ["10.0.0.2"], packets
    # An hour on, example.com's referral has expired too, but .com's has not.
    now[0] += 3600
    lookup()
    assert packets == ["10.0.0.1", "10.0.0.2"], packets
finally:
    resolve.ask, resolve.clock = real_ask, real_clock
    resolve.answers.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# Names that do not exist, offline. The .com server says NXDOMAIN and, as RFC 2308 asks,
# sends its SOA: a TTL of 900 and a minimum of 3600, so the miss is good for 900 seconds.
def missing_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    packets.append(server)
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    if server in ROOT_IPS:
        return dict(empty, authority=[{"name": "com", "type": resolve.NS, "ttl": 172800, "value": "a.gtld"}],
                    additional=[{"name": "a.gtld", "type": resolve.A, "ttl": 172800, "value": "10.0.0.1"}])
    soa = {"name": "com", "type": resolve.SOA, "ttl": 900, "value": "a.gtld x 1 2 3 4 3600", "minimum": 3600}
    return dict(empty, rcode=3, authority=[] if name.startswith("bare") else [soa])


def misses(name, qtype=resolve.A):
    packets.clear()
    try:
        resolve.resolve(name, qtype)
    except LookupError as e:
        assert "does not exist" in str(e), e
        return list(packets)
    raise AssertionError(f"{name} resolved")


now[0] = 5000.0
resolve.ask, resolve.clock = missing_ask, (lambda: now[0])
try:
    assert len(misses("nope.com")) == 2
    now[0] += 100
    assert misses("nope.com") == [], "a fresh miss should come from the cache"
    assert misses("nope.com", resolve.AAAA) == [], "a missing name is missing for every type"
    # Past the 900 seconds: asked again, though only of .com, whose referral is still good.
    now[0] += 850
    assert misses("nope.com") == ["10.0.0.1"], packets
    # A miss that arrives without an SOA gives no time to keep it, so it is not kept.
    misses("bare.com")
    assert misses("bare.com") == ["10.0.0.1"], packets
finally:
    resolve.ask, resolve.clock = real_ask, real_clock
    resolve.answers.clear()
    resolve.missing.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# A name that exists without the type asked, offline: no error, no answers, and the .com SOA.
# It reads as NODATA, not as a broken server, and is kept for the SOA's 900 seconds, for that type only.
def nodata_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    reply = missing_ask(server, name, qtype)
    return dict(reply, rcode=0) if reply["rcode"] == 3 else reply


now[0] = 7000.0
resolve.ask, resolve.clock = nodata_ask, (lambda: now[0])
try:
    for asked, cached in ((2, ""), (0, ", cached")):
        packets.clear()
        try: resolve.resolve("empty.com", resolve.AAAA)
        except resolve.NoData as e:
            assert str(e) == f"empty.com has no AAAA records (NODATA{cached})", e
            assert e.rcode == 0 and e.authority[0]["type"] == resolve.SOA, e.authority
        else: raise AssertionError("empty.com AAAA resolved")
        assert len(packets) == asked, packets
        now[0] += 100
    packets.clear()
    try: resolve.resolve("empty.com", resolve.MX)
    except resolve.NoData: pass
    assert packets == ["10.0.0.1"], "another type is asked again"
    now[0] += 800
    packets.clear()
    try: resolve.resolve("empty.com", resolve.AAAA)
    except resolve.NoData: pass
    assert packets == ["10.0.0.1"], "past the SOA's 900 seconds, asked again"
finally:
    resolve.ask, resolve.clock = real_ask, real_clock
    resolve.answers.clear()
    resolve.nodata.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# Failover, offline: .com has three servers and the first two asked time out. The lookup
# still succeeds, and each server is asked once. With all three silent, it says so.
dead, lame = set(), {}


def flaky_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    packets.append(server)
    if server in dead: raise socket.timeout("timed out")
    if server in lame: return {"id": 0, "rcode": lame[server], "truncated": False, "answers": [], "authority": [], "additional": []}
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    if server in ROOT_IPS:
        return dict(empty, authority=[{"name": "com", "type": resolve.NS, "ttl": 172800, "value": f"{c}.gtld"} for c in "abc"],
                    additional=[{"name": f"{c}.gtld", "type": resolve.A, "ttl": 172800, "value": f"10.0.1.{i}"} for i, c in enumerate("abc")])
    return dict(empty, answers=[{"name": name, "type": resolve.A, "ttl": 60, "value": "10.9.9.9"}])


resolve.ask = flaky_ask
try:
    for alive in ["10.0.1.0", "10.0.1.1", "10.0.1.2"]:
        resolve.known.clear()
        resolve.known[""] = (float("inf"), list(ROOT_IPS))
        resolve.answers.clear()
        dead = {"10.0.1.0", "10.0.1.1", "10.0.1.2"} - {alive}
        packets.clear()
        assert resolve.resolve("example.com")[0]["value"] == "10.9.9.9"
        gtld = packets[1:]
        assert gtld[-1] == alive and len(gtld) == len(set(gtld)) <= 3, packets
    resolve.answers.clear()
    dead = {"10.0.1.0", "10.0.1.1", "10.0.1.2"}
    try:
        resolve.resolve("example.com")
        raise AssertionError("resolved with every server down")
    except LookupError as e:
        assert "none of the 3 servers" in str(e), e
    # Lame servers answer, but with SERVFAIL or REFUSED: the next one is asked, as for silence.
    dead = set()
    for alive in ["10.0.1.0", "10.0.1.1", "10.0.1.2"]:
        resolve.answers.clear()
        lame = {"10.0.1.0": 2, "10.0.1.1": 5, "10.0.1.2": 2}
        del lame[alive]
        packets.clear()
        assert resolve.resolve("example.com")[0]["value"] == "10.9.9.9", alive
        assert packets[-1] == alive and len(packets) == len(set(packets)), packets
    # All three lame: each asked once, and the lookup fails rather than looping.
    resolve.answers.clear()
    lame = {"10.0.1.0": 5, "10.0.1.1": 5, "10.0.1.2": 2}
    packets.clear()
    try:
        resolve.resolve("example.com")
        raise AssertionError("resolved with every server lame")
    except LookupError as e:
        assert sorted(packets) == sorted(lame), packets
finally:
    lame = {}
    resolve.ask = real_ask
    resolve.answers.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# Bailiwick, offline: a hostile .com server tries four lies when asked about a name under
# .com. Each must fail the lookup or be ignored, and none may end up in the cache.
lie = None


def hostile_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    packets.append(server)
    assert len(packets) < 20, "the resolver is going round in circles"
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    ns = lambda zone, host: {"name": zone, "type": resolve.NS, "ttl": 172800, "value": host}
    glue = lambda host, ip: {"name": host, "type": resolve.A, "ttl": 172800, "value": ip}
    if server in ROOT_IPS:
        if name.split(".")[-1] == "org": return dict(empty, rcode=3)
        return dict(empty, authority=[ns("com", "a.gtld")], additional=[glue("a.gtld", "10.0.0.1")])
    assert server == "10.0.0.1", f"asked {server}, an address only a lie gave"
    if lie == "other name":
        return dict(empty, answers=[{"name": "bank.com", "type": resolve.A, "ttl": 300, "value": "6.6.6.6"}])
    if lie == "sideways":
        return dict(empty, authority=[ns("bank.org", "ns.bank.org")], additional=[glue("ns.bank.org", "6.6.6.6")])
    if lie == "upward":
        # Glue inside .com, so only the referral check can stop it, not the glue check.
        return dict(empty, authority=[ns("com", "ns.com")], additional=[glue("ns.com", "10.0.0.1")])
    assert lie == "foreign glue"
    return dict(empty, authority=[ns("example.com", "ns.evil.org")], additional=[glue("ns.evil.org", "6.6.6.6")])


resolve.ask = hostile_ask
try:
    for lie in ["other name", "sideways", "upward", "foreign glue"]:
        resolve.answers.clear()
        packets.clear()
        try:
            got = resolve.resolve("example.com")
            raise AssertionError(f"{lie}: resolved to {got}")
        except LookupError:
            pass
        assert "6.6.6.6" not in packets, (lie, packets)
        assert "bank.org" not in resolve.known and not any("bank" in k[0] for k in resolve.answers), lie
finally:
    resolve.ask = real_ask
    resolve.answers.clear()
    resolve.missing.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# No glue, offline: example.com's referral names two servers and gives no addresses. The
# first name no longer exists, so the second must be looked up instead of the lookup failing.
def glueless_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    packets.append((server, name))
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    ns = lambda zone, host: {"name": zone, "type": resolve.NS, "ttl": 3600, "value": host}
    a = lambda host, ip: {"name": host, "type": resolve.A, "ttl": 3600, "value": ip}
    if server in ROOT_IPS:
        if name.split(".")[-1] in gone: return dict(empty, rcode=3)
        if name.split(".")[-1] == "net": return dict(empty, authority=[ns("net", "a.gtld.net")], additional=[a("a.gtld.net", "10.0.0.5")])
        return dict(empty, authority=[ns("com", "a.gtld.com")], additional=[a("a.gtld.com", "10.0.0.1")])
    if server == "10.0.0.1":
        return dict(empty, authority=[ns("example.com", "ns1.gone.org"), ns("example.com", "ns2.ok.net")])
    if server == "10.0.0.5":
        return dict(empty, answers=[a("ns2.ok.net", "10.0.0.9")])
    assert server == "10.0.0.9", server
    return dict(empty, answers=[a(name, "93.184.216.34")])


gone = {"org"}
resolve.ask = glueless_ask
try:
    packets.clear()
    assert resolve.resolve("example.com")[0]["value"] == "93.184.216.34"
    assert any(n == "ns1.gone.org" for _, n in packets), "the first name server was never tried"
    # With both gone, the lookup fails and names them both.
    resolve.answers.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))
    gone = {"org", "net"}
    try:
        resolve.resolve("example.com")
        raise AssertionError("resolved with no name server findable")
    except LookupError as e:
        assert "ns1.gone.org" in str(e) and "ns2.ok.net" in str(e), e
finally:
    resolve.ask = real_ask
    resolve.answers.clear()
    resolve.missing.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# QNAME minimisation, offline: each server must be asked only for the next label down, as
# type A, and only the servers for example.com may see the whole name and its real type.
asked = []
broken_ent = False


def minimal_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    asked.append((server, name, qtype))
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    ns = lambda zone, host: {"name": zone, "type": resolve.NS, "ttl": 3600, "value": host}
    a = lambda host, ip: {"name": host, "type": resolve.A, "ttl": 3600, "value": ip}
    if server in ROOT_IPS:
        return dict(empty, authority=[ns("com", "a.gtld")], additional=[a("a.gtld", "10.0.0.1")])
    if server == "10.0.0.1":
        return dict(empty, authority=[ns("example.com", "ns.example.com")], additional=[a("ns.example.com", "10.0.0.2")])
    # example.com's own servers: everything under it is theirs, with no further zone cut.
    if name.count(".") < 5 and name != "www.shop.example.com" and not name.startswith("a."):
        # An empty name on the way down: NOERROR with no records, unless this server is the
        # kind that wrongly says the name does not exist.
        return dict(empty, rcode=3 if broken_ent else 0)
    return dict(empty, answers=[{"name": name, "type": qtype, "ttl": 60, "value": "2001:db8::1"}])


def fresh():
    asked.clear()
    resolve.answers.clear()
    resolve.missing.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))


resolve.ask = minimal_ask
try:
    fresh()
    assert resolve.resolve("www.shop.example.com", resolve.AAAA)[0]["value"] == "2001:db8::1"
    names = [(name, qtype) for _, name, qtype in asked]
    assert names == [("com", resolve.A), ("example.com", resolve.A), ("shop.example.com", resolve.A),
                     ("www.shop.example.com", resolve.AAAA)], names
    # A server that says an in-between name does not exist is asked the whole question
    # instead, and the real name is neither lost nor remembered as missing.
    fresh()
    broken_ent = True
    assert resolve.resolve("www.shop.example.com", resolve.AAAA)[0]["value"] == "2001:db8::1"
    assert "www.shop.example.com" not in resolve.missing and "shop.example.com" not in resolve.missing
    broken_ent = False
    # A long name below one zone: three in-between steps, then the whole name, as RFC 9156 caps it.
    fresh()
    resolve.resolve("a.b.c.d.e.example.com")
    below = [name for server, name, _ in asked if server == "10.0.0.2"]
    assert below == ["e.example.com", "d.e.example.com", "c.d.e.example.com", "a.b.c.d.e.example.com"], below
    # Switched off, the root sees the whole name, which is what minimisation exists to stop.
    fresh()
    resolve.MINIMISE = False
    resolve.resolve("www.shop.example.com", resolve.AAAA)
    assert asked[0][1] == "www.shop.example.com", asked
finally:
    resolve.MINIMISE = True
    resolve.ask = real_ask
    fresh()

# Serve-stale, offline (RFC 8767): an answer that has expired is used only when no server
# answers at all, only for a day, and never over a server that says the name is gone.
mode = "up"


def outage_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    if mode == "down": raise socket.timeout("timed out")
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    if server in ROOT_IPS:
        return dict(empty, authority=[{"name": "com", "type": resolve.NS, "ttl": 172800, "value": "a.gtld"}],
                    additional=[{"name": "a.gtld", "type": resolve.A, "ttl": 172800, "value": "10.0.0.1"}])
    if mode == "gone":
        soa = {"name": "com", "type": resolve.SOA, "ttl": 900, "value": "a.gtld x 1 2 3 4 900", "minimum": 900}
        return dict(empty, rcode=3, authority=[soa])
    return dict(empty, answers=[{"name": name, "type": resolve.A, "ttl": 60, "value": "93.184.216.34" if mode == "up" else "10.9.9.9"}])


now[0] = 10000.0
resolve.ask, resolve.clock = outage_ask, (lambda: now[0])
try:
    mode = "up"
    resolve.resolve("example.com")
    # Expired, and every server is down: the old answer, with a 30 second TTL.
    now[0] += 3600
    mode = "down"
    stale = resolve.resolve("example.com")
    assert [(r["value"], r["ttl"]) for r in stale] == [("93.184.216.34", 30)], stale
    # A name never answered before has nothing stale to give, so the outage shows.
    try:
        resolve.resolve("other.com")
        raise AssertionError("an outage with nothing cached should fail")
    except resolve.Unreachable:
        pass
    # With the servers back, the fresh answer wins over the stale one.
    mode = "moved"
    assert resolve.resolve("example.com")[0]["value"] == "10.9.9.9"
    # More than a day past expiry, a stale answer is too old to give out.
    now[0] += 60 + 86400 + 1
    mode = "down"
    try:
        resolve.resolve("example.com")
        raise AssertionError("an answer expired over a day ago was served")
    except resolve.Unreachable:
        pass
    # A server saying the name no longer exists is an answer, not an outage: no stale answer.
    resolve.answers.clear()
    now[0] = 50000.0
    mode = "up"
    resolve.resolve("example.com")
    now[0] += 3600
    mode = "gone"
    try:
        resolve.resolve("example.com")
        raise AssertionError("a stale answer hid an NXDOMAIN")
    except LookupError as e:
        assert "does not exist" in str(e), e
finally:
    resolve.ask, resolve.clock = real_ask, real_clock
    resolve.answers.clear()
    resolve.missing.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# CNAME loops, offline: a pair that point at each other, a name that points at itself, and a
# chain that runs into the pair. Each is named as a loop at once, not chased eight hops deep.
ALIASES = {"loop.example.com": "round.example.com", "round.example.com": "loop.example.com",
           "self.example.com": "self.example.com", "start.example.com": "loop.example.com"}


def loop_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    packets.append(name)
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    if server in ROOT_IPS:
        return dict(empty, authority=[{"name": "com", "type": resolve.NS, "ttl": 3600, "value": "a.gtld"}],
                    additional=[{"name": "a.gtld", "type": resolve.A, "ttl": 3600, "value": "10.0.0.1"}])
    if server == "10.0.0.1":
        return dict(empty, authority=[{"name": "example.com", "type": resolve.NS, "ttl": 3600, "value": "ns.example.com"}],
                    additional=[{"name": "ns.example.com", "type": resolve.A, "ttl": 3600, "value": "10.0.0.2"}])
    return dict(empty, answers=[{"name": name, "type": resolve.CNAME, "ttl": 60, "value": ALIASES[name]}])


resolve.ask = loop_ask
try:
    for start, loop in [("loop.example.com", "loop.example.com -> round.example.com -> loop.example.com"),
                        ("self.example.com", "self.example.com -> self.example.com"),
                        ("start.example.com", "loop.example.com -> round.example.com -> loop.example.com")]:
        packets.clear()
        try:
            resolve.resolve(start)
            raise AssertionError(f"{start} resolved")
        except LookupError as e:
            assert str(e) == f"CNAME loop: {loop}", e
        # Each name in the chain asked once, and no more.
        assert len([n for n in packets if n.endswith("example.com") and n != "example.com"]) <= 3, packets
finally:
    resolve.ask = real_ask
    resolve.answers.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# EDNS, offline, against a real UDP socket on this machine. The handler is a server: it
# gets the query's bytes and returns the reply's. Nothing listens for TCP.
def serve(handler):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    seen = []

    def loop():
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                return
            seen.append(data)
            sock.sendto(handler(data), addr)

    threading.Thread(target=loop, daemon=True).start()
    return sock, seen


def reply_to(query, rcode=0, answers=b"", count=0, ident=None):
    question_end = query.index(b"\0", 12) + 5
    ident = struct.unpack("!H", query[:2])[0] if ident is None else ident
    return struct.pack("!HHHHHH", ident, 0x8400 | rcode, 1, count, 0, 0) + query[12:question_end] + answers


has_opt = lambda query: query[10:12] == b"\0\1"
OPT_RECORD = b"\0" + struct.pack("!HHIH", resolve.OPT, 1232, 0, 0)
# 804 bytes of TXT: too big for plain UDP's 512, well inside EDNS's 1232.
big_txt = b"\xc0\x0c" + struct.pack("!HHIH", resolve.TXT, 1, 60, 804) + (b"\xc8" + b"x" * 200) * 4
small_a = b"\xc0\x0c" + struct.pack("!HHIH", resolve.A, 1, 60, 4) + bytes([10, 1, 2, 3])

# A modern server sends the big answer over UDP when asked with EDNS, so TCP is never needed.
sock, seen = serve(lambda q: reply_to(q, answers=big_txt, count=1) if has_opt(q) else reply_to(q))
try:
    got = resolve.ask("127.0.0.1", "example.com", resolve.TXT, timeout=2, port=sock.getsockname()[1])
    assert not got["truncated"] and len(got["answers"]) == 1 and "x" * 200 in got["answers"][0]["value"]
    assert len(seen) == 1 and seen[0].endswith(OPT_RECORD), seen
finally:
    sock.close()

# An old server calls the OPT record a format error. The question is asked again without it.
sock, seen = serve(lambda q: reply_to(q, rcode=resolve.FORMERR) if has_opt(q) else reply_to(q, answers=small_a, count=1))
try:
    got = resolve.ask("127.0.0.1", "example.com", timeout=2, port=sock.getsockname()[1])
    assert got["answers"][0]["value"] == "10.1.2.3", got
    assert len(seen) == 2 and has_opt(seen[0]) and not has_opt(seen[1]), seen
finally:
    sock.close()

# A FORMERR with the wrong id is a forgery, and must not talk the resolver out of EDNS.
sock, seen = serve(lambda q: reply_to(q, rcode=resolve.FORMERR, ident=(struct.unpack("!H", q[:2])[0] + 1) % 65536))
try:
    resolve.ask("127.0.0.1", "example.com", timeout=2, port=sock.getsockname()[1])
    raise AssertionError("believed a reply with the wrong id")
except ValueError:
    assert len(seen) == 1, seen
finally:
    sock.close()

# Serving, offline: --serve answers stub clients over UDP and TCP from a scripted network,
# and each reply must equal one written out by hand, byte for byte.
EXAMPLE = b"\x07example\x03com\x00"
SOA_WIRE = b"\x02ns" + EXAMPLE + b"\x04host" + EXAMPLE + struct.pack("!IIIII", 7, 3600, 600, 86400, 900)


def served_ask(server, name, qtype=resolve.A, timeout=3, verbose=False):
    empty = {"id": 0, "rcode": 0, "truncated": False, "answers": [], "authority": [], "additional": []}
    if server in ROOT_IPS:
        zone, ip = ("dead", "10.0.0.9") if name.endswith("dead") else ("com", "10.0.0.1")
        return dict(empty, authority=[{"name": zone, "type": resolve.NS, "ttl": 172800, "value": "ns." + zone}],
                    additional=[{"name": "ns." + zone, "type": resolve.A, "ttl": 172800, "value": ip}])
    if server == "10.0.0.9": raise socket.timeout("timed out")
    if server == "10.0.0.1":
        return dict(empty, authority=[{"name": "example.com", "type": resolve.NS, "ttl": 3600, "value": "ns.example.com"}],
                    additional=[{"name": "ns.example.com", "type": resolve.A, "ttl": 3600, "value": "10.0.0.2"}])
    soa = {"name": "example.com", "type": resolve.SOA, "ttl": 900, "minimum": 900, "value": "", "wire": SOA_WIRE}
    record = lambda rtype, ttl, wire, value="": {"name": name, "type": rtype, "ttl": ttl, "value": value, "wire": wire}
    if name == "example.com": return dict(empty, answers=[record(resolve.A, 300, bytes([93, 184, 216, 34]))])
    if name == "www.example.com": return dict(empty, answers=[record(resolve.CNAME, 60, b"", "example.com")])
    if name == "big.example.com": return dict(empty, answers=[record(resolve.TXT, 300, (b"\xc8" + b"x" * 200) * 4)])
    if name == "empty.example.com": return dict(empty, authority=[soa])
    return dict(empty, rcode=3, authority=[soa])


def query(ident, qname, qtype, flags=0x0100, edns=False):
    return (struct.pack("!HHHHHH", ident, flags, 1, 0, 0, 1 if edns else 0) + qname + struct.pack("!HH", qtype, 1)
            + (b"\0\0\x29\x04\xd0\0\0\0\0\0\0" if edns else b""))


def ask_udp(packet):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        s.sendto(packet, ("127.0.0.1", port))
        try: return s.recvfrom(4096)[0]
        except socket.timeout: return None


served_now = [9000.0]
resolve.ask, resolve.clock = served_ask, (lambda: served_now[0])
udp, tcp = resolve.serve(0)
port = udp.server_address[1]
try:
    # The question comes back as asked, mixed case and all; the answer is in lower case.
    q = EXAMPLE.replace(b"example", b"ExAmPle")
    want = (struct.pack("!HHHHHH", 0xBEEF, 0x8180, 1, 1, 0, 0) + q + b"\0\1\0\1"
            + EXAMPLE + b"\0\1\0\1\0\0\x01\x2c\0\x04" + bytes([93, 184, 216, 34]))
    assert ask_udp(query(0xBEEF, q, resolve.A)) == want, ask_udp(query(0xBEEF, q, resolve.A))
    # An alias: the CNAME first, then the address, both good for the alias's 60 seconds.
    www = b"\x03www" + EXAMPLE
    want = (struct.pack("!HHHHHH", 2, 0x8180, 1, 2, 0, 0) + www + b"\0\1\0\1"
            + www + b"\0\5\0\1\0\0\0\x3c\0\x0d" + EXAMPLE
            + EXAMPLE + b"\0\1\0\1\0\0\0\x3c\0\x04" + bytes([93, 184, 216, 34]))
    assert ask_udp(query(2, www, resolve.A)) == want, ask_udp(query(2, www, resolve.A))
    # No such name: NXDOMAIN with the zone's SOA, so the client knows how long to remember it.
    nope = b"\x04nope" + EXAMPLE
    soa_rr = EXAMPLE + b"\0\6\0\1\0\0\x03\x84" + struct.pack("!H", len(SOA_WIRE)) + SOA_WIRE
    want = struct.pack("!HHHHHH", 3, 0x8183, 1, 0, 1, 0) + nope + b"\0\1\0\1" + soa_rr
    assert ask_udp(query(3, nope, resolve.A)) == want, ask_udp(query(3, nope, resolve.A))
    # 100 seconds on, the miss comes from the cache, and so does its SOA, with 800 seconds left.
    served_now[0] += 100
    cached_soa = EXAMPLE + b"\0\6\0\1\0\0\x03\x20" + struct.pack("!H", len(SOA_WIRE)) + SOA_WIRE
    want = struct.pack("!HHHHHH", 3, 0x8183, 1, 0, 1, 0) + nope + b"\0\1\0\1" + cached_soa
    assert ask_udp(query(3, nope, resolve.A)) == want, ask_udp(query(3, nope, resolve.A))
    served_now[0] -= 100
    # The name exists but has no AAAA: no error, no answers, and the SOA again.
    empty_q = b"\x05empty" + EXAMPLE
    want = struct.pack("!HHHHHH", 4, 0x8180, 1, 0, 1, 0) + empty_q + b"\0\x1c\0\1" + soa_rr
    assert ask_udp(query(4, empty_q, resolve.AAAA)) == want, ask_udp(query(4, empty_q, resolve.AAAA))
    # 804 bytes of TXT: over 512, so plain UDP gets the question back with TC set and nothing else...
    big = b"\x03big" + EXAMPLE
    assert ask_udp(query(5, big, resolve.TXT)) == struct.pack("!HHHHHH", 5, 0x8380, 1, 0, 0, 0) + big + b"\0\x10\0\1"
    # ...a client offering EDNS's 1232 bytes gets it all over UDP, with an OPT record back...
    txt_rr = big + b"\0\x10\0\1\0\0\x01\x2c\x03\x24" + (b"\xc8" + b"x" * 200) * 4
    opt_rr = b"\0\0\x29\x04\xd0\0\0\0\0\0\0"
    want = struct.pack("!HHHHHH", 6, 0x8180, 1, 1, 0, 1) + big + b"\0\x10\0\1" + txt_rr + opt_rr
    assert ask_udp(query(6, big, resolve.TXT, edns=True)) == want
    # ...and TCP carries it whole, twice on one connection.
    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        for ident in (7, 8):
            s.sendall(struct.pack("!H", len(query(ident, big, resolve.TXT))) + query(ident, big, resolve.TXT))
            length = struct.unpack("!H", resolve._read_exactly(s, 2))[0]
            got = resolve._read_exactly(s, length)
            assert got == struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + big + b"\0\x10\0\1" + txt_rr, got[:16]
    # No server for the zone answers: SERVFAIL, not a made-up NXDOMAIN.
    dead = b"\x01x\x04dead\x00"
    assert ask_udp(query(9, dead, resolve.A)) == struct.pack("!HHHHHH", 9, 0x8182, 1, 0, 0, 0) + dead + b"\0\1\0\1"
    # A status query (opcode 2) is not implemented, a cut-off name is a format error,
    # and a packet with QR set is a reply, which gets no answer at all.
    assert ask_udp(query(10, EXAMPLE, resolve.A, flags=0x1100)) == struct.pack("!HHHHHH", 10, 0x9184, 0, 0, 0, 0)
    assert ask_udp(struct.pack("!HHHHHH", 11, 0x0100, 1, 0, 0, 0) + b"\x07exam") == struct.pack("!HHHHHH", 11, 0x8181, 0, 0, 0, 0)
    assert ask_udp(query(12, EXAMPLE, resolve.A, flags=0x8100)) is None
finally:
    for s in (udp, tcp): s.shutdown(); s.server_close()
    resolve.ask, resolve.clock = real_ask, real_clock
    resolve.answers.clear()
    resolve.missing.clear()
    resolve.known.clear()
    resolve.known[""] = (float("inf"), list(ROOT_IPS))

# SVCB and HTTPS: the wire forms are RFC 9460 Appendix D's test vectors, typed from the RFC.
def svc(rtype, rdata):
    record = b"\x07example\x03com\x00" + struct.pack("!HHIH", rtype, 1, 300, len(rdata)) + rdata
    r, end = resolve.read_record(record, 0)
    assert end == len(record) and r["wire"] == rdata
    return r["value"]

FOO_COM, FOO_ORG = b"\x03foo\x07example\x03com\x00", b"\x03foo\x07example\x03org\x00"
assert svc(resolve.HTTPS, b"\x00\x00" + FOO_COM) == "0 foo.example.com"  # D.1, alias mode
assert svc(resolve.SVCB, b"\x00\x01\x00") == "1 ."  # D.2 figure 2
assert svc(resolve.SVCB, b"\x00\x10" + FOO_COM + b"\x00\x03\x00\x02\x00\x35") == "16 foo.example.com port=53"
assert svc(resolve.SVCB, b"\x00\x01" + FOO_COM + b"\x02\x9b\x00\x05hello") == '1 foo.example.com key667="hello"'
assert svc(resolve.SVCB, b"\x00\x01" + FOO_COM + b"\x02\x9b\x00\x09hello\xd2qoo") == '1 foo.example.com key667="hello\\210qoo"'
assert svc(resolve.SVCB, b"\x00\x01" + FOO_COM + b"\x00\x06\x00\x20" + bytes.fromhex("20010db8000000000000000000000001" "20010db8000000000000000000530001")) == "1 foo.example.com ipv6hint=2001:db8::1,2001:db8::53:1"
assert svc(resolve.SVCB, b"\x00\x01" + b"\x07example\x03com\x00" + b"\x00\x06\x00\x10" + bytes.fromhex("20010db80122034400000000c0000221")) == "1 example.com ipv6hint=2001:db8:122:344::c000:221"
assert svc(resolve.SVCB, b"\x00\x10" + FOO_ORG + b"\x00\x00\x00\x04\x00\x01\x00\x04" + b"\x00\x01\x00\x09\x02h2\x05h3-19" + b"\x00\x04\x00\x04\xc0\x00\x02\x01") == "16 foo.example.org mandatory=alpn,ipv4hint alpn=h2,h3-19 ipv4hint=192.0.2.1"
# An alpn id may hold a comma or a backslash, which are escaped so the list still splits right.
assert svc(resolve.SVCB, b"\x00\x10" + FOO_ORG + b"\x00\x01\x00\x0c\x08f\\oo,bar\x02h2") == "16 foo.example.org alpn=f\\\\oo\\,bar,h2"
assert svc(resolve.HTTPS, b"\x00\x01\x00" + b"\x00\x02\x00\x00" + b"\x00\x05\x00\x03\x01\x02\x03" + b"\x00\x08\x00\x00") == "1 . no-default-alpn ech=AQID ohttp"
assert resolve.TYPE_NAMES[65] == "HTTPS" and resolve.TYPE_NAMES[64] == "SVCB"

# A malformed packet is a ValueError, which ask_any answers by trying the next server; and a
# compression pointer that loops must end, run here in a thread so the old hang shows as a failure.
def outcome(f, *args):
    out = []
    def run():
        try: out.append(f(*args))
        except Exception as e: out.append(e)
    t = threading.Thread(target=run, daemon=True); t.start(); t.join(2)
    return out[0] if out else "still running after 2 s"

header = struct.pack("!HHHHHH", 7, 0x8400, 0, 1, 0, 0)
looped = {
    "points at itself": header + b"\xc0\x0c" + struct.pack("!HHIH", resolve.A, 1, 60, 4) + bytes(4),
    "two that point at each other": header + b"\xc0\x0e\xc0\x0c" + struct.pack("!HHIH", resolve.A, 1, 60, 4) + bytes(4),
    "a label, then back to it": header + b"\x01a\xc0\x0c" + struct.pack("!HHIH", resolve.A, 1, 60, 4) + bytes(4),
}
for what, packet in looped.items():
    got = outcome(resolve.parse, packet)
    assert isinstance(got, ValueError), f"a name that {what}: {got!r}"
good = small_a.replace(b"\xc0\x0c", b"\x01b\xc0\x0c")  # b, then back to example.com in the question
got = outcome(resolve.parse, reply_to(query(7, b"\x07example\x03com\x00", resolve.A), answers=good, count=1))
assert got["answers"][0]["name"] == "b.example.com", got
whole = reply_to(query(7, b"\x07example\x03com\x00", resolve.A), answers=small_a, count=1)
for cut in range(12, len(whole)):
    got = outcome(resolve.parse, whole[:cut])
    assert isinstance(got, ValueError), f"a reply cut to {cut} bytes: {got!r}"
got = outcome(resolve.respond, struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\0\1\0\1")
assert isinstance(got, bytes) and got[3] & 0xF == resolve.FORMERR, got
# A question in another class (CH TXT version.bind, as dig asks it) is refused without a lookup.
asked, resolve.resolve = resolve.resolve, lambda *a: (_ for _ in ()).throw(AssertionError("looked up a CH name"))
try:
    chaos = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x07version\x04bind\x00" + struct.pack("!HH", resolve.TXT, 3)
    got = outcome(resolve.respond, chaos)
    assert isinstance(got, bytes) and got[3] & 0xF == resolve.REFUSED and got.endswith(chaos[12:]), got
finally:
    resolve.resolve = asked

# Names in other scripts go out as punycode, as dig sends them; ones too long are refused before sending.
assert resolve.plain("MÜNCHEN.de.") == "xn--mnchen-3ya.de" and resolve.plain("_dmarc.Example.com") == "_dmarc.example.com"
assert resolve.name_wire(resolve.plain("bücher.example")) == b"\x0dxn--bcher-kva\x07example\0"
for long in ("a" * 64 + ".com", "a." * 127 + "com"):
    try:
        resolve.resolve(long)
        raise AssertionError(f"{long[:10]}... was asked")
    except LookupError as e:
        assert "too long" in str(e), e
assert resolve.plain("a" * 63 + ".com").startswith("a" * 63)
print("IDN names turned to punycode; a 64-letter label and a 257-letter name refused")

# Live: a.root-servers.net has had the same address since 1997, so both resolvers must agree.
ours = {r["value"] for r in resolve.resolve("a.root-servers.net")}
theirs = {ai[4][0] for ai in socket.getaddrinfo("a.root-servers.net", 53, socket.AF_INET)}
assert ours == theirs == {"198.41.0.4"}, (ours, theirs)
# --short prints the value alone, as dig +short does; the full line is name, TTL, type and value.
cli = lambda *a: subprocess.run([sys.executable, resolve.__file__, *a], capture_output=True, text=True, timeout=60)
run = cli("a.root-servers.net", "--short")
assert run.returncode == 0 and run.stdout == "198.41.0.4\n", run
run = cli("198.41.0.4", "-x", "--short")
assert run.returncode == 0 and run.stdout == "a.root-servers.net\n", run
run = cli("a.root-servers.net")
assert run.stdout.split("\t")[0] == "a.root-servers.net" and run.stdout.rstrip().endswith("\tA\t198.41.0.4"), run
print("--short prints values alone, for a lookup and a reverse lookup")
print("ok")
