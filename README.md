# Resolve

A DNS resolver written from the packet up, in one Python file with no
dependencies. It does what your operating system's resolver hides from you:
starts at a root server, follows each referral down, and prints the answer.

    $ python resolve.py en.wikipedia.org -v
      192.203.230.10   en.wikipedia.org A -> 0 answers, 6 authority, 12 glue
      199.249.112.1    en.wikipedia.org A -> 0 answers, 3 authority, 6 glue
      208.80.154.238   en.wikipedia.org A -> 1 answers, 0 authority, 0 glue
      en.wikipedia.org is an alias for dyna.wikimedia.org
      199.249.120.1    dyna.wikimedia.org A -> 0 answers, 3 authority, 6 glue
      208.80.153.231   dyna.wikimedia.org A -> 1 answers, 0 authority, 0 glue
    dyna.wikimedia.org	180	A	198.35.26.224

Three hops: a root server says "ask the .org servers", an .org server says
"ask wikimedia's servers", and one of those answers. The answer is an alias,
so it goes again, this time starting from the .org server it already knows.

## What it handles

- A, AAAA, NS, CNAME, MX, TXT, SRV, PTR, CAA, DNSKEY, DS and RRSIG records,
  decoded from their wire form, and reverse lookups with `-x ADDRESS` for IPv4
  and IPv6.
- HTTPS and SVCB records (RFC 9460), which tell a browser before it connects
  that a site speaks HTTP/3, on which port and at which addresses:
  `cloudflare.com HTTPS` gives `1 . alpn=h3,h2 ipv4hint=... ipv6hint=...`.
- TLSA records (RFC 6698, DANE), which pin the certificate a mail or web
  server must present, and SSHFP records (RFC 4255), which publish a server's
  SSH key fingerprints so a first connection can be checked:
  `_25._tcp.mail.ietf.org TLSA` gives `3 1 1 38A881...`.
- NAPTR records (RFC 3403), which SIP and ENUM use to say which protocols a
  service speaks and where: `sip2sip.info NAPTR` gives
  `20 100 "s" "SIP+D2U" "" _sip._udp.sip2sip.info`.
- LOC records (RFC 1876), where a host says it is on the globe:
  `caida.org LOC` gives `32 53 1.000 N 117 14 25.000 W 107.00m 30m 10m 10m`.
- DNSSEC validation with `--dnssec` (in `dnssec.py`): the answer is used only
  if its signature chains up to the root zone's published key, through each
  zone's DS record in its parent. RSA/SHA-256, RSA/SHA-512, ECDSA P-256 and P-384, and Ed25519,
  written from the arithmetic up, with no crypto library. A forged answer is
  called BOGUS and not printed; an unsigned zone is called insecure, but only
  when its signed parent proves the zone has no DS, with NSEC, NSEC3 or NSEC3
  opt-out. An empty answer, no such name or no such record, needs the same
  signed proof, and so does an answer made from a wildcard.
- Name compression, the pointers that let a reply say "same name as byte 12".
- Referrals with glue (the name servers' addresses come along) and without
  (a name server's own name has to be resolved first, from scratch, and if one cannot be found the next is tried).
- CNAME chains, with a chain that loops back named as a loop, and NXDOMAIN
  when a name does not exist.
- QNAME minimisation (RFC 9156): each server is asked only about the next
  label down, so the root learns that you wanted something in `.org`, not
  that it was `en.wikipedia.org`.
- EDNS0: every query offers to take 1,232-byte UDP replies, so most big
  answers no longer need the TCP retry, and a server too old for EDNS is
  asked again without it.
- Truncation: a reply over 512 bytes arrives cut off with a flag set, and the
  same question is asked again over TCP.
- A cache that keeps every answer and referral for exactly as long as its TTL
  allows, so asking twice sends no packets the second time, and remembers
  names that do not exist for as long as their zone's SOA record says.
- Serve-stale (RFC 8767): if no server answers at all, an answer that expired
  less than a day ago is given out with a 30 second TTL rather than failing.
- Failover: a server that times out or refuses is skipped, and each of the
  zone's other servers is tried before the lookup gives up.
- Bailiwick checks: a server is believed only about its own part of the tree,
  so a reply cannot slip in an answer for another name, a referral sideways or
  back up, or an address for a name server outside its zone.
- A server mode, `--serve [PORT]`: other programs on this machine can use it
  as their DNS server, over UDP and TCP, with its cache shared between them.

## Why

I wanted to know what actually happens between typing a name and getting an
address, and the only way to know is to send the packets yourself. It took
one afternoon. [DOCS.md](DOCS.md) is what I learned.

## Running it

    python resolve.py NAME [A|AAAA|NS|MX|TXT|SRV|NAPTR|LOC|PTR|SOA|CAA|HTTPS|SVCB|TLSA|SSHFP|DS|DNSKEY|TYPEnn] [-v] [--dnssec] [--short]
    python resolve.py github.com --short   # 140.82.114.4, the values alone, as dig +short
    python resolve.py --serve 5300      # then: dig @127.0.0.1 -p 5300 example.com
    python test_resolve.py
    python test_dnssec.py

    $ python resolve.py cloudflare.com AAAA --dnssec
    cloudflare.com	300	AAAA	2606:4700::6810:85e5
    cloudflare.com	300	AAAA	2606:4700::6810:84e5
    ; secure: . key 38696 (RSA/SHA-256), the root trust anchor
    ;   com key 19718 (ECDSA P-256/SHA-256), vouched for by a DS in .
    ;   cloudflare.com key 2371 (ECDSA P-256/SHA-256), vouched for by a DS in com
    ;   cloudflare.com AAAA signed by cloudflare.com key 34505

The test parses a packet built by hand, breaks on any parsing mistake, checks
the cache against a scripted network that counts every packet while a fake
clock jumps forward, and then checks one live answer against the system
resolver. The DNSSEC test replays real signed answers recorded from the root,
org, nl and four zones under them, refuses ten kinds of forgery made from
them, and then proves cloudflare.com live.
