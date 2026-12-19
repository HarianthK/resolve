# What I learned writing a DNS resolver

## The packet is small and old

A query is 12 bytes of header, the name as length-prefixed labels
(`\x07example\x03com\x00`), then two 16-bit numbers for type and class. The
reply has the same header with counts for four sections: questions, answers,
authority, additional. That is the whole format, from 1987, and it is what
every device on the internet still sends.

## Recursion is a flag you can turn off

Byte 2 of the header holds the flags. The one everyone's resolver sets is RD,
"recursion desired": it asks a server like 8.8.8.8 to do the work. Leave it
off and a public resolver returns nothing, but an authoritative server
returns what it has: either an answer, or a referral to whoever is closer.
Following referrals yourself is called iterative resolution, and it is what
8.8.8.8 does on your behalf.

## A referral is the authority section plus glue

When a root server does not know `example.com`, it fills the authority
section with the NS records for `com` and the additional section with the
addresses of those servers. The addresses are "glue". Without them you would
have to resolve `a.gtld-servers.net` before you could ask it anything, and
resolving that needs the `.net` servers, which the root also has to tell you
about. Glue is only sent when the name server is inside the zone being
referred to; `pages.github.io` points at `dns3.p05.nsone.net`, which is not
under `.io`, so the `.io` servers send no glue and the resolver has to go
back to the root for the name server's own address first.

## Name compression is a pointer into the same packet

Names repeat constantly in a reply, so a name can be replaced anywhere by two
bytes with the top two bits set and a 14-bit offset into the packet. Reading a
name means following pointers, and the subtlety is where reading resumes: a
pointer ends the name, so the parser continues after the two pointer bytes,
not after the name it jumped to. Getting this wrong shifts every later record
and the parser reads garbage, which is why the test builds a packet with a
pointer by hand.

## 512 bytes was the limit

Plain DNS over UDP stops at 512 bytes. A server with more to say sends what
fits and sets the TC flag, and the client is expected to ask again over TCP,
where the message is prefixed by its length. `google.com TXT` has 17 records
and is truncated at 443 bytes; more surprisingly, the root's referral for
`.com` is truncated too, at 509 bytes, so a UDP-only client sees fewer glue
addresses than exist. EDNS0 raises the limit, but the fallback still has to
be there.

Now every query carries EDNS0: one extra record at the end, type OPT, with no
name, whose class field is not a class at all but the reply size the asker can
take. It asks for 1,232 bytes, the figure DNS Flag Day 2020 settled on because
a reply that size crosses any network without being split into fragments, and
fragments are what get lost and what spoofing attacks used to ride in on. With
it, `google.com TXT` comes back over UDP in one round trip instead of two plus
a TCP handshake. `microsoft.com TXT` is bigger still, 58 records, and still
falls back to TCP, as it should.

A server too old to know EDNS answers FORMERR, a format error, and the resolver
asks it again the 1987 way. That retry is only taken once the reply's id has
matched the query's, since otherwise anyone able to guess where a query was
going could forge a FORMERR and push every lookup back to plain DNS. The tests
run against a real UDP socket on this machine, playing a modern server, an old
one and a forger; nothing listens for TCP there, so a test that needed the TCP
fallback would fail rather than quietly pass.

## Caching is what makes the real thing fast

A lookup from nothing is three round trips for most names: root, top-level
domain, the name's own servers. A real resolver remembers every referral and
answer for its TTL, the number each record carries saying how many seconds it
may be kept, and this one now does too.

Answers are kept by name and type until their TTL is up, and a cached answer is
returned with the seconds it has left rather than the TTL it arrived with, as a
real resolver's is. Referrals are kept by zone with their own expiry, which is
usually far longer: `.com`'s name servers are good for two days, a site's
answer often for five minutes. So after an answer expires, the next lookup
starts at the site's own servers, one packet; only when those expire too does it
go back to `.com`, and only after two days to the root. An alias is kept for as
long as both the alias and what it points at are valid.

The test for this does not touch the network. A scripted fake answers as the
root, `.com` and a site would, counts every packet, and a clock that the test
controls jumps forward past each expiry in turn. It expects three packets, then
none, then one, then two, and each wrong expiry rule breaks a different one of
those.

## Remembering what does not exist

A name that does not exist costs the same three round trips as one that does,
and a typo or a probe for a missing name tends to be asked again. RFC 2308 says
how long to remember the answer: the server sends the zone's SOA record in the
authority section beside its NXDOMAIN, and the shorter of that record's own TTL
and its last field, the minimum, is the time. For example.com that is 1,800
seconds, so the second lookup of a made-up name under it takes no packets.

Two details are easy to get wrong. A missing name is missing for every type, so
the miss is kept by name, not by name and type: asking for its IPv6 address next
must not go back to the network. And an NXDOMAIN that arrives without an SOA
gives no time to keep it, so it is not kept at all. The offline test covers both,
and the SOA record is now decoded instead of shown as raw bytes.

A name that exists but has no records of the type asked (NODATA) comes back
with no error, no answers and the same SOA. Until 11-15 the lookup loop took
that reply for a broken server and said it "had no answer and no referral".
Now an SOA with no NS records beside it means NODATA: the error says the name
has no records of that type, and RFC 2308 section 5 applies the same SOA timer.
Unlike a missing name, NODATA is kept by name and type, since the name may well
have other types. Five breakages fail the test: not keeping it, not spotting
it, the wrong timer, keeping it by name alone, and reading another type's entry.

## A zone has many servers because some are always down

Every referral names several servers, usually between two and thirteen, and
the first version picked one at random and gave up if it did not answer. That
is fine on a good day and wrong on an ordinary one: a delegation can point at
a server that no longer serves the zone, and some networks cannot reach some
root servers at all. Now each of the zone's servers is tried once, in random
order, before the lookup fails. A server that answers with the wrong query id
counts as not answering, since that reply could be a forgery.

The offline test lets .com have three servers, makes two of them time out, and
checks for each choice of survivor that the lookup succeeds without asking any
server twice, then that it fails cleanly when all three are silent.

## A server is only believed about its own zone

A reply can carry anything, and the first version believed all of it. Asked
about example.com, a .com server could answer with a record for bank.com and
it would be returned and cached as example.com's address. It could refer the
question to bank.org, and that referral would be cached for every later
lookup under bank.org. It could refer back to .com, and the loop following
referrals would never end. This is the hole cache poisoning used for years.

The fix is the bailiwick rule, which real resolvers apply to every reply:

- Only answer records whose name is the name asked are read.
- A referral must hand down a zone strictly between the server's zone and the
  name: example.com from a .com server, never bank.org and never .com again.
- Glue, the addresses that come with a referral, is believed only for name
  servers inside the server's own zone. A .com server can vouch for
  ns.example.com but not for ns.evil.org, whose address is looked up from the
  root instead.

The last rule costs real lookups a little: .com servers send glue for .net
name servers too, which is now ignored, so github.com takes extra queries to
find its name servers. Six real names still resolve. The offline test plays a
.com server that tries each of the four lies, and checks that each one fails
the lookup and that the planted address is never contacted or cached.

## Telling each server only what it needs

A classic resolver sends the whole name to every server on the way down. The
root, which only knows where `.org` lives, still learns that someone wanted
`en.wikipedia.org`. QNAME minimisation, RFC 9156, asks each server about the
next label below the zone it serves and nothing more: the root is asked about
`org`, the `.org` servers about `wikipedia.org`, and only Wikipedia's own servers
see the whole name and the record type actually wanted. The in-between
questions are asked as type A, which the RFC recommends over NS because some
servers mishandle NS questions.

Three things make it work on real servers. A name with no zone starting at it
comes back as an empty NOERROR, so the same servers are asked about the next
label down. A server that wrongly answers NXDOMAIN for such an empty name, an
old bug the RFC warns about, is not believed: the whole question is asked
instead, and nothing is remembered as missing on the strength of an in-between
answer. And after three in-between steps inside one zone, the whole name is
asked, as the RFC caps it, so a long name cannot cost a query per label.

The price is extra queries where a name has labels that are not zones.
`en.wikipedia.org` still takes five queries; `www.bbc.co.uk` went from six to
eleven, because `co.uk` is not a zone of its own and the CNAME it ends at,
`www.bbc.co.uk.pri.bbc.co.uk`, sits three non-zone labels deep. The cache makes
that a one-off. The tests check the exact names and types each server is asked,
the NXDOMAIN fallback, and the cap, and `MINIMISE = False` turns it all off.

## An old answer beats no answer

When a zone's servers all go quiet, a strict resolver fails every lookup the
moment its cached answers expire, even though those answers were very likely
still right. RFC 8767 lets a resolver keep using an expired answer in that one
situation. Here an expired answer up to a day old is given out when no server
answers at all, with a TTL of 30 seconds so whoever asked comes back soon and
gets a fresh one once the servers are up.

The line that matters is between no answer and an answer. A server that says
the name no longer exists has answered, and hiding that behind a stale address
would keep sending people to a name that is gone. So the timeouts that end a
lookup now raise their own error, `Unreachable`, and only that one is caught;
NXDOMAIN, a bailiwick violation and a CNAME loop all still fail. The test plays
an outage, a recovery, an answer past the one day limit and a name that
disappears, and each of four deliberate breakages makes one of them fail.

## Random source ports and IDs are the security

The query id is 16 bits and the reply must carry the same one. That, plus a
random source port, is all that stops someone on the path from answering
first with a lie. It is thin, which is why DNSSEC and DNS over HTTPS exist.

## Checking the signatures

DNSSEC does not hide anything; it signs. Each signed zone has keys in DNSKEY
records, and next to every set of records (all the A records of a name, say)
it publishes an RRSIG: which key signed, when the signature starts and stops
being valid, and the signature itself. A resolver that sets the DO bit in its
query gets the RRSIGs alongside the answer.

A signature only proves the zone's own key signed it, and anyone can make a
key. What makes it worth something is the chain. The zone's parent publishes
a DS record for it, a hash of the child's key-signing key, and the DS is itself
signed by the parent's keys, whose own DS sits in the grandparent, and so on up
to the root. The root has no parent, so its key is the one thing taken on
trust: `ANCHORS` holds the hashes IANA publishes of the two root keys, KSK-2017
(tag 20326) and KSK-2024 (tag 38696). Checking `cloudflare.com` is then:

1. the root's DNSKEY set, which must hold a key matching an anchor and be
   signed by it;
2. the DS for `com` in the root, signed by a root key;
3. `com`'s DNSKEY set, holding the key that DS hashes and signed by it;
4. the same again for `cloudflare.com` in `com`;
5. the A records, signed by one of `cloudflare.com`'s keys.

What gets signed is not the bytes that arrived. RFC 4034 section 6 defines a
canonical form: names spelled out in full (no compression pointers) and in
lower case, the records of a set sorted by their data, and the TTL the signer
set rather than the one a cache has been counting down. So the parser now
keeps a `wire` field for every record, its data with any names in it written
out that way. Each of those rules has a test that fails when the rule is
dropped: unsorted records break the root's two-key set, upper case breaks MX,
and a cached TTL of 5 still proves out.

The two algorithms nearly every zone uses are written out, with no crypto
library. RSA/SHA-256 (the root and `org`) is one modular exponentiation: raise
the signature to the key's exponent and the result must be the PKCS #1 v1.5
padding around the hash. ECDSA P-256 (`com`, Cloudflare, most zones signed
lately) is arithmetic on an elliptic curve: with the key a point Q and the
signature (r, s), the point (e/s)G + (r/s)Q must have r as its x coordinate,
where e is the hash. It takes about 30 milliseconds a signature in plain
Python. Checks run against signatures made by the zones' own signing software,
so a mistake in the arithmetic shows up as a real signature refused.

Three outcomes, not two. Secure means the chain held. Bogus means something
claims to be signed and the claim fails, and the answer is not printed at all.
Insecure means nothing says the answer should be signed: `github.com` has no DS
in `com`, so there is nothing to check it against. The trap is that an
attacker can also strip signatures from a signed answer. So an unsigned answer
is only insecure if its zone (the nearest name above it with an SOA) has no
DS; in a signed zone it is bogus.

Ed448 and the old SHA-1 algorithms count as insecure, as RFC 4035 says to
treat algorithms a validator does not know.

### Proving a DS is not there

"No DS, so insecure" was at first taken at the parent's word, and that was a
hole: an attacker who could stop a signed zone's DS from arriving got the zone
called insecure, not bogus, and its forged answers believed. A signed zone
cannot just say a name has nothing; it has to prove it, with records that list
what does exist and are signed like anything else.

NSEC (RFC 4034) is the plain version: an NSEC at a name gives the next name in
the zone, in canonical order, and every type this name has. So an NSEC at
`google.se`, signed by `se`, listing NS but not DS, proves `google.se` is a
delegation with no DS. NSEC lets anyone walk the whole zone by following the
next names, so most big zones use NSEC3 (RFC 5155) instead, which does the
same over hashed names: SHA-1 of the name and a salt, iterated, written in
base32hex as the record's first label. An NSEC3 whose hash is
`google.nl`'s, listing NS but not DS, proves the same thing for `nl`.

`com`, `org`, `net` and most others go one step further with opt-out. Their
millions of unsigned delegations get no NSEC3 records of their own at all. The
proof instead has two parts: an NSEC3 matching the closest name above that
does exist (`com` itself), and an NSEC3 flagged opt-out whose range of hashes
covers the next name down (`github.com`), which says "anything in here may be
an unsigned delegation". That is the weaker statement, but it is all that is
there to check, and it still stops a signed zone's DS from being dropped,
since a signed child always has its own NSEC3 with the DS bit set.

`dnssec.py` now checks all three, and every record the proof rests on must
carry the parent's valid signature. A missing DS with no such proof is bogus.
The same check runs when an answer arrives unsigned: its zone's keys are
looked up, and only a proven missing DS makes it insecure. NSEC3 with more
than 150 iterations is called insecure, as RFC 9276 allows, rather than spent
time on. The proofs that come with empty answers are checked too; see below.

The parser keeps them now: a reply with no answer and no referral raises
`NoData`, a `LookupError` that carries the authority section, where the NSEC
or NSEC3 records and their signatures are. The hash is checked against RFC
5155's own example, `example` with salt `aabbccdd` and 12 iterations. The
test records `google.se` (NSEC), `google.nl` (NSEC3) and `github.com` (opt-out),
and refuses six forged denials: the proof removed, `github.com`'s proof
replayed for `cloudflare.com`, a missing `nl` name passed off as a zone, and the signatures taken off the NSEC3, the
covering opt-out NSEC3 and the NSEC. Six breakages fail it: hashing the
encloser instead of the next closer name, hashing the name's text instead of
its wire form, not checking the covering record's signature, not checking the
NSEC's, accepting a missing DS with no proof, and not tracing an unsigned
answer to its zone. Two of those first passed, because the tests that should
have caught them failed earlier for another reason; the tests now strip one
signature at a time.

### Proving an answer is empty

An empty answer is the last thing an attacker could forge freely: drop a
signed name's records, say "no such name", and a validator that only checks
records that are there has nothing to check. So an empty answer now needs the
same kind of proof, signed by the zone the name is in. An NXDOMAIN reply
raises `NoData` too, with its authority section, and the proof is one of four:

- No such record, NSEC: an NSEC at the name itself whose types leave out the
  type asked and CNAME. ietf.org and cloudflare.com make these up on the fly
  even for names that do not exist, a single NSEC from the name to the name
  with a zero byte in front, so they never have to say NXDOMAIN at all.
- No such name, NSEC (RFC 4035 section 5.4): one NSEC whose span, in canonical
  order, covers the name strictly inside, and one that covers `*.` plus the
  closest encloser, so no wildcard could have answered either. The closest
  encloser is the longest proper ancestor shared with the covering record's
  ends.
- No such record, NSEC3: an NSEC3 matching the name's hash, same rule.
- No such name, NSEC3 (RFC 5155 section 7.2.2): the closest-encloser proof
  `proves_no_ds` already used, plus a record covering the hash of the
  wildcard at that encloser. If the covering record is opt-out, the name could
  be an unsigned delegation in that span, so the answer is insecure, not
  proven. Every `.com` name that does not exist is this case.

An NSEC at a delegation, with NS but no SOA, is the parent speaking, and
says nothing about the child's own types, so it only counts for a DS question.
A covering NSEC whose owner is a delegation above the name is refused for the
same reason. A denial with no NSEC signatures at all goes the way an unsigned
answer does: insecure only if the zone is proven unsigned, bogus otherwise.
The canonical order is the labels read from the right, each as lowercase
bytes, which a tuple of bytes in Python compares correctly as it is.

The test records six empty answers: no such name in `nlnetlabs.nl` (NSEC) and
`nl` (NSEC3), no such record at `nlnetlabs.nl` (NSEC) and `nl` (NSEC3), an
on-the-fly NSEC from `ietf.org`, and an opt-out span in `com`. It refuses
fourteen forged denials: the wildcard NSEC removed, either NSEC's signature
removed, the whole denial unsigned, a denial replayed for a name and type that
exist (`nlnetlabs.nl` A, `www.ietf.org` A, `nl` NS), the denial replayed for
the name at the end of its own NSEC's span, and each of `nl`'s three NSEC3
records removed or stripped of its signature in turn. Nine breakages fail it:
ignoring the type in the bitmap, not requiring either wildcard proof, not
checking the cover's or the wildcard's signature for NSEC, the cover's for
NSEC3, accepting an opt-out span, accepting an unsigned denial, and counting
a span's ends as inside it. Three of those first passed. Two needed the
signature tests, and the third showed the closest encloser could come out as
the name itself; it is now held to a proper ancestor. One of the DS proof's
breakages, not requiring the opt-out flag, also passed until a test passed off
a name `nl` says does not exist as an unsigned zone.

### Wildcards

A zone with `*.dnsviz.net` answers every name under it that does not exist
on its own. The answer is signed once, for the wildcard, and the RRSIG's
labels field says so: 2 for a name of 3 labels, which `signed_data` already
turned back into `*.dnsviz.net` to check the signature. But that signature
says nothing about which name it was expanded for, so an attacker can copy
it onto any name under the zone, `www.dnsviz.net` included, which exists and
has its own records. RFC 4035 section 5.3.4 closes this: the answer must come
with signed proof that no closer name exists, an NSEC covering the next
closer name (one label below the wildcard's parent), or an NSEC3 covering its
hash. resolve now keeps the NSEC and NSEC3 records from the authority section
of a signed answer, and `validate` requires that proof whenever the labels
count is short.

It has to be the next closer name, not the full one. The NSEC at `dnsviz.net`
runs from `www.dnsviz.net` round to the apex, so it covers
`a.www.dnsviz.net`, a name under one that exists, where the wildcard does not
apply. Checked against the full name, that replay passed; the test now
makes it.

Online signers such as Route 53 (`herokuapp.com`) sign each expanded answer
for its own name, with the full label count, and need no proof. Of about 100
zones tried, signed and not, only `dnsviz.net` had a wildcard signed ahead of time, so
the test records its answers for `zq9x-wild.dnsviz.net` and
`a.b.zq9x.dnsviz.net`, and refuses four forgeries: the NSEC removed, its
signature removed, and the wildcard replayed for `www.dnsviz.net` and
`a.www.dnsviz.net`. Four breakages fail it: not checking wildcards, checking
the full name, not checking the NSEC's signature, and misreading the labels
count.

No live zone found proves a wildcard with NSEC3 either (another 24 tried,
from `nic.cz` to `desec.io`, none with a wildcard at all), so the NSEC3 form
is tested on RFC 5155's own example, appendix B.4: `a.z.w.example MX` from
`*.w.example`, with the NSEC3 at `q04jk...` covering the hash of the next
closer name `z.w.example`. The records are the RFC's, built into a real reply
and read by `resolve.parse`, but the RFC signed them with RSA/SHA-1, which
resolve does not accept, so the test signs them again with an Ed25519 key of
its own. It spells out the signed owner `*.w.example` itself rather than
using `signed_data`, so a mistake there cannot be signed and checked the same
way. The RFC's hash of `z.w.example` is checked too.

As printed, that NSEC3 has the opt-out flag set, and resolve calls the
answer insecure. That follows the RFC's own section 12.2: inside an opt-out
span, names are not signed, so "signed wildcard expansions" can be inserted.
With opt-out cleared it is secure. Four forgeries are refused: the wildcard
replayed for `x.w.example`, which exists, and for a name under it; the NSEC3's
signature zeroed; and the NSEC3 removed. Four breakages fail it: the NSEC3
checked against the full name, its signature not checked, opt-out taken as
secure, and any NSEC3 taken as the cover.

### Ed25519

Algorithm 15 (RFC 8080) is Ed25519, on a different curve again, the twisted
Edwards curve -x^2 + y^2 = 1 + d x^2 y^2 modulo 2^255 - 19. Its addition law
is one formula with no special cases, not even for doubling or the identity,
which makes it the shortest of the three to write. A point travels as its y
with one bit for x's sign, so decoding takes a square root mod p. A signature
(R, S) holds when S times the base point equals R plus h times the key, h
being SHA-512 of R, the key and the signed data. It is checked against RFC
8032's own test vectors and, live, against `ed25519.nl` and `ed25519.no`,
two zones signed with nothing else.

Of three breakages, two fail the test (R and the key hashed in the wrong
order, the sign of d flipped). The third, inverting the sign bit when
decoding, changes nothing at all, and that is right: it negates every point
the same way, the base point included, and negating both sides of
S*B = R + h*A leaves it true. So it is not a bug a test could see.

### ECDSA P-384

Algorithm 14 is the same ECDSA as 13 on a bigger curve, P-384, with SHA-384 as
the hash and 48-byte numbers where P-256 has 32. Both curves have a = -3, so
the doubling formula is the same, and the curve became a parameter: modulus,
b, order, base point and hash, picked by the algorithm number. The constants
were checked by putting the base point on the curve and multiplying it by the
order, which must give the point at infinity; a wrong digit fails both.

No live zone signed with P-384 turned up, so the test is RFC 6605 section 6.2's
example: its key, its DS (digest type 4, SHA-384) and its signature over
`www.example.net` A. ECDSA signatures are randomised, but the RFC's is a real
one made by a real signer, so verifying it says the arithmetic is right. A
flipped bit in r or s is bogus, a flipped bit in the key no longer matches the
DS, and the signature is refused a day after it expired. Eight breakages
(the old `== 13` dispatch, SHA-256 as the hash, 32-byte numbers, each of
`on_curve`, `add` and `times` falling back to P-256's modulus, one digit of the
base point, and 14 missing from the known algorithms) all fail it.

### Two bugs it found in the resolver

The root itself had never been asked about. `build_query` wrote the empty name
as an empty label and then the end of the name, two zero bytes, and the root
servers called it a format error. It now writes names with `name_wire`, which
writes the root as the one zero byte it is.

And the cache sent DS questions to the wrong servers. Once `cloudflare.com`
has been looked up, its own servers are cached as the place to start for any
name under it, and they are asked for its DS. But the DS lives in the parent,
`com`, and the child's servers have nothing to say. A question for a DS now
never starts at the zone it is about.

### Testing it

`test_dnssec.py` replays answers recorded from the real servers on 2026-10-24
(`python test_dnssec.py --record` asks again), at the time they were
recorded, so the signatures are still in date. They cover RSA at the root,
`org` and `nlnetlabs.nl`, ECDSA in `com`, `nl` and the zones below, a CNAME
that is signed too (`www.sidn.nl`), an MX set (names inside the data), and an
unsigned zone. Then it forges: an address changed, a signature bit changed,
the signature stripped, a DS changed, `org`'s key changed, the MX names
upper-cased, a DS signed by the zone itself, the answers a year later, and a
trust anchor that is not the root's. The last is the attack the DS exists for:
an attacker's own ECDSA key that signs its own key set and the answer
correctly, and is refused only because no DS hashes it. Finally it proves
`cloudflare.com` live.

Eleven breakages, one at a time, each fail it: records left unsorted, names
left in their case, the validity window ignored, the key tag folded wrongly,
ECDSA's two multipliers swapped, the wrong RSA padding, keys trusted without
the DS, stripped signatures called insecure, a DS's signer not checked, the DS
asked of the child, and the root sent as two zero bytes. The first run of that
loop was wrong: two breakages failed with the previous breakage's message,
because a change of the same size, restored within the same second, left
Python's cached bytecode looking current. The loop now deletes `__pycache__`
and runs `python -B`.

## Answering other programs

`--serve` turns the resolver into a server. A stub client, the kind built into
every operating system, sends one question with the RD bit set ("recursion
desired"), and the server does the whole walk from the root and sends back one
reply. The parsing was all there already; the new part is writing records back
out. Each parsed record already kept its data in canonical form, with any names
inside spelled out in full for DNSSEC, and that form is also legal on the wire,
so a reply is just the question echoed back and the records written out again,
uncompressed.

Five details took more care than the packing:

- The question goes back exactly as it was asked, letter case included. Some
  clients send names in random case and reject a reply that doesn't match
  (the "0x20" trick against forged replies).
- `resolve()` follows a CNAME itself and returns only the final records, so
  the reply puts one CNAME in front, from the name asked to the name answered.
  A stub client that sees an answer for a name it never asked about throws it
  away. A chain of several aliases is collapsed into one, with the shortest
  TTL in the chain.
- No such name (NXDOMAIN), no records of that type (NODATA, rcode 0 with no
  answers), and no server answering (SERVFAIL) are three different replies.
  `NoData` now carries the rcode so these stay apart. The first two carry the
  zone's SOA record, so the client knows how long it may remember the miss. A
  miss served from the cache keeps its SOA, with the TTL counting down to when
  the miss expires. At first the cache kept only that expiry time and the SOA
  was lost.
- Plain UDP replies stop at 512 bytes. A client that sends an OPT record says
  how much it can take. Anything bigger goes back as the question alone with
  TC set, and the client asks again over TCP, which the server also listens on.
- A packet with QR set is a reply, not a question. It gets no answer, so two
  servers pointed at each other can't bounce packets forever.

It listens on 127.0.0.1 only. An open resolver on a public address gets used
to amplify floods of traffic at other people. One lock serves one lookup at a
time, because the caches are plain dicts shared by every request.

### Testing it

The offline test serves from a scripted network, and every reply is written
out by hand, byte by byte, rather than rebuilt with the server's own encoder.
It covers:

- an answer to a mixed-case question
- an alias
- NXDOMAIN, fresh and then from the cache
- NODATA
- a big TXT record three ways: truncated over plain UDP, whole over EDNS, and
  twice on one TCP connection
- SERVFAIL
- an opcode it doesn't implement, a name cut off partway, and a reply sent to
  it as if it were a question

Fifteen breakages each fail it. One of them, a cached miss served as SERVFAIL,
passed at first, which is why the second NXDOMAIN check exists. Two more
drop the cached SOA or freeze its TTL.

Live, dnspython (installed outside the repo) asked it for en.wikipedia.org,
gmail.com MX, a missing name, google.com TXT (truncated, then over TCP) and
cloudflare.com AAAA, and read every reply correctly. Windows' `nslookup`
can't be used as the client: given `-port=5300`, it sent nothing to that
port.

## HTTPS records

Most large sites now publish an HTTPS record next to their addresses. It says,
before a browser has opened a connection, which protocols the site speaks (an
`alpn` of h3 means HTTP/3, so the browser can skip trying TCP first), on which
port, and which addresses to try, so one lookup does the work of three. SVCB is
the same record for any service. The record is a priority, where 0 means an
alias to another name, a target name, where `.` means this same name, and a
list of key, length and value parameters in increasing key order.

Each known key has its own value format: a list of key names for
`mandatory`, length-prefixed protocol ids for `alpn`, a 16-bit port, packed
IPv4 and IPv6 addresses for the hints, base64 for the encrypted ClientHello
config, and nothing at all for `no-default-alpn` and `ohttp`. An unknown key
prints as `keyNNNNN` with its value quoted, with bytes outside printable ASCII
as `\DDD`. A protocol id may contain a comma or a backslash, so both are
escaped with a backslash inside the `alpn` list, which keeps the list
splittable. The target is never compressed in the wire form, so the record's
own bytes are already its canonical form for the server mode and DNSSEC.

The checks use RFC 9460's Appendix D test vectors, typed from the RFC rather
than produced by this code, plus one for the valueless keys and base64. A
live lookup of cloudflare.com and www.google.com matched dnspython's answer
field for field. Ten breakages each fail a check: no escaping of a comma or of
a backslash, the port read little-endian, `mandatory` printed as numbers,
hints read two bytes apart, the root target printed as nothing, unknown keys
left unnumbered, a valueless key given `=`, HTTPS missing from the names the
command line accepts, and raw bytes printed instead of `\DDD`.

## TLSA and SSHFP: fingerprints published in the DNS

Both records answer the same question for a different protocol: what should
the server at this name prove it has? A TLSA record, at a name such as
`_25._tcp.mail.ietf.org` (port 25, TCP), pins a TLS certificate. Its three
numbers say which certificate in the chain (3 is the server's own), whether the
match is on the whole certificate or only its public key (1), and how it is
compared (1 is a SHA-256 hash); the rest is the hash. An SSHFP record pins an
SSH host key: the key's algorithm (4 is Ed25519), the hash (1 is SHA-1, 2
SHA-256), then the fingerprint. Neither is worth much without DNSSEC, since a
forged answer could pin a forged key, so `--dnssec` is the way to ask for them.

Both are shown as dig shows them, the numbers then the hash in upper-case hex.
The check builds each from the example in its RFC (4255 section 3.3, 6698
section 2.3) with the type numbers written out, not taken from resolve.py. The
live answers for `_25._tcp.mail.ietf.org TLSA` and `ftp.netbsd.org SSHFP`
matched Google's public resolver. Five breakages, all caught: SSHFP given the
wrong type number, TLSA read with only two fields, the hash in lower case,
TLSA left out of the names, and the first two fields swapped.

## A reply that is broken on purpose

Three things in a reply could hurt the resolver rather than just being wrong.

A compressed name is a pointer to a name earlier in the packet, and nothing
stopped a pointer from pointing at itself, or two from pointing at each other.
`read_name` then followed them forever. A server could freeze a lookup with two
bytes, and any client of `--serve` could freeze a serving thread the same way.
Every pointer must now land before the last place it jumped to, as dnspython
requires. A real server always points back at a name it has already written,
so nothing honest is refused, and since each jump goes lower the name always ends.

A reply cut short raised `IndexError` or `struct.error`. `ask_any` tries the next
server only on `OSError` or `ValueError`, so one bad server ended the whole lookup.
`parse` now turns both into a `ValueError`.

A record whose stated length ran past the end of the packet was read as
whatever bytes were there, so a cut-off A record came back as an empty address.
It is now refused. This check found that the CAA test's own hand-built record
said 19 bytes and held 18.

Each of the four guards (the pointer check, the error in `parse`, the length check,
and `respond` treating a `ValueError` as a format error) was removed in turn,
and the tests failed every time.

## A server that answers SERVFAIL or REFUSED

A lame server, one listed for a zone that no longer serves it, usually still
answers, with SERVFAIL or REFUSED instead of silence. `ask_any` used to take
that reply as the zone's word. Asked for the whole name, it ended the lookup
with "had no answer and no referral", although the zone's other servers would
have answered. Now those two codes count like a timeout: the next server is
asked. If every server says it, the first such reply is used, so the lookup
still fails once and does not loop. The test makes two of the three .com
servers lame, each in turn, and then all three; run against the old code, the
first case fails.

## Names in other scripts, and names too long to send

`münchen.de` went out as raw UTF-8 bytes, which no zone holds, so the
lookup ended at the de servers with no answer. DNS carries such names as
punycode, `xn--mnchen-3ya.de`, which is what dig, nslookup and browsers send.
A label with letters outside ASCII is now converted with Python's `idna` codec;
ASCII labels are left alone, so `_dmarc` and `*` still work.

A label of 64 letters or more was sent anyway. Its length byte then reads as
the start of a compression pointer, so the server got a broken question and
the error came back as "no answer and no referral". Names now stop before
sending when a label passes 63 characters or the name passes 253, the limits
in RFC 1035.

Both happen in `plain()`, which `resolve()` and `dnssec.validate()` call on
the way in. `münchen.de` now resolves to 194.246.166.100, the address Google's
8.8.8.8 gives. `test_resolve.py` checks the punycode and both refusals.

## A mail or service target of the root, and a misspelt type

`example.com MX` failed with "none of the 6 servers asked about example.com
answered". Every server did answer, with `0 .`: a null MX (RFC 7505), which
says the domain takes no mail. The root name reads back as an empty string, so
the MX value was "0 " and splitting it for the canonical form ran off the end,
the IndexError became "a malformed reply", and each reply was thrown away in
turn. SRV had the same split, and `0 0 0 .` is how RFC 2782 says a service is
not offered. Both now keep the host name they read, show the root as ".", as
dig does, and build the wire form from the name itself.

A record type the table does not know, such as `MXX`, fell back to A without a
word, so a typo gave an answer to a different question. It is now refused with
the list of types there are. `test_resolve.py` builds a null MX and an empty SRV
by hand and runs `example.com MXX`; the two records fail on the old code.

## Questions in another class

`respond()` read the question's type but skipped its class, so every question
was looked up as internet (IN). `dig CH TXT version.bind`, the usual way to ask
a server what software it runs, sent a real recursive lookup for
`version.bind`, and any records it found went back as IN answers to a CH
question. The server now answers only class IN or ANY (255). Any other class
gets REFUSED with the question echoed back, and nothing is looked up. The test
replaces `resolve()` with one that fails if it is called; the old code calls it.

## A port that cannot be served on

`--serve` on a port another program holds, or on one past 65535, ended in a traceback from deep inside socketserver. Both now print one line, `resolve: cannot answer on port N: reason`, and exit 1. The check in `test_resolve.py` holds a UDP port open itself, so it does not depend on what else is running.

## The values alone

A script that wants an address had to cut the fourth tab-separated column out of every line. `--short` prints each record's value and nothing else, one a line, as `dig +short` does: `resolve.py github.com --short` prints the address, and with `-x` it prints the name. With `--dnssec` it prints the values of the validated answer without the chain of keys below it, since a bogus or insecure answer still exits 1 and says why, so a script can trust the exit status.

The tests that use the command line ask the real root servers, as the last check in `test_resolve.py` already did. `a.root-servers.net` has had 198.41.0.4 since 1997, so `--short` must print exactly that line, its reverse lookup exactly `a.root-servers.net`, and the full form must still be name, TTL, type and value split by tabs.

## Any type by number

A type the resolver has no decoder for, NAPTR or LOC say, could not be asked for, and if one came back it printed as Python bytes, `b'\n\x00...'`. RFC 3597 gives every type a generic spelling: the question is `TYPE35`, and the data is `\# ` then its length and its bytes in hex, which is what dig prints for a type it does not know. Both are taken now. `type_name` gives the name or `TYPE` and the number, and every message that names a type goes through it, so a NODATA for type 99 says `TYPE99` rather than `99`, and the DNSSEC messages no longer say `None`. SOA was already known and simply missing from the usage line.

Live, `sip2sip.info TYPE35` gives two NAPTR records and `ckdhr.com TYPE29` a LOC. The test parses a type-99 answer with four bytes and one with none, and refuses `TYPE65536`, `TYPE` and `TYPE1x` on the command line. Keeping the bytes, letting 65536 through and printing the bare number are each caught.

## NAPTR

Asked as `TYPE35`, NAPTR printed as hex, so they get a decoder. RFC 3403 lays one out as order and preference, two 16-bit numbers, then three length-prefixed strings (flags, services, a regexp), then a replacement name, which the RFC says is never compressed. It prints as dig does: the strings in quotes, a backslash before a backslash, a byte outside printable ASCII as `\DDD`, and a root replacement as `.`. A string that runs past the end of the record is refused rather than read into the next one. For DNSSEC the signed form keeps the numbers and strings and spells out the name in lower case, as RFC 4034 section 6.2 lists NAPTR among the types whose names are lowered.

Live, `sip2sip.info NAPTR` gives three records, UDP, TCP and TLS. The test uses RFC 3403's own example, whose regexp `!^urn:cid:.+@([^\.]+\.)(.*)$!\2!i` has three backslashes, and a SIP record with a mixed-case name. Keeping the name's case in the signed form, dropping the length check and printing the strings unescaped are each caught.

## LOC

A LOC record (RFC 1876) says where a host is: latitude, longitude and altitude, then how big it is and how sure the numbers are. Latitude and longitude are thousandths of an arc second counted from 2^31, so values above 2^31 are north or east and values below are south or west; altitude is centimetres above a base 100 km below the WGS 84 ellipsoid. The three sizes are one byte each, a digit times a power of ten in centimetres, and a byte with either half above 9 is refused, as is a latitude past 90 or a longitude past 180 degrees. Only version 0 exists, so any other version, or a record that is not 16 bytes, prints in the generic form rather than being guessed at.

It prints as dig does, whole metres for the sizes and two decimals for the altitude. The test uses the records caida.org, ckdhr.com and alink.net serve, and the expected text was read from dnspython, not worked out from this code. dnspython calls exactly 2^31 north and east, so this does too; dig was not at hand to compare that one case. Dropping the minus on the altitude, the digit check, the version check, or the wrap of minutes at 60 is each caught.
