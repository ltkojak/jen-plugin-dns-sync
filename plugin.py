"""
Local DNS Sync plugin for Jen.
Pushes DHCP names (from active leases, reservations, and IPAM Lite
entries) into a Pi-hole or AdGuard Home local DNS server, so a name
like `nas.lan` resolves on the LAN without Kea DDNS — which assumes a
BIND-style server most homelabs don't run. Unbound has no write API,
so a target-less "Export Unbound local-data" download covers it.
Version lives in manifest.json — not duplicated here.

Verify-first (read 2026-09-24, pinned here per CLAUDE.md's round-5
recipe — every path/payload below is quoted from the vendor's own
source, not a blog post or a guess):

Pi-hole v6 (FTL) — OpenAPI source, not the rendered docs (which are a
JS app the doc-reading tool can't execute): github.com/pi-hole/FTL,
`src/api/docs/content/specs/{auth,config}.yaml` @ master, 2026-09-24.
  * `POST {url}/api/auth` body `{"password": "<pw>"}` -> `{"session":
    {"valid": bool, "sid": "<token>"|null, "csrf": "<token>"|null,
    "validity": <seconds>, "message": "<str>"}}`. `sid` is null and
    `valid` may still be true when the box has no password set.
  * Session auth via header `X-FTL-SID: <sid>` (one of four accepted
    auth methods — `auth.yaml`'s `x_header_sid` scheme). No CSRF
    header needed with header-based auth; CSRF is for cookie auth only
    ("it's not needed with other authentication methods" per the
    endpoint's own description).
  * `config.yaml`: the URL template is literally `/config/{element}/
    {value}` (`main.yaml` lines 240-244) — `{element}` itself contains
    a literal `/`, e.g. `dns/hosts`, so the real path has three
    segments after `/api/config/`: `dns/hosts/<value>`.
  * `GET {url}/api/config/dns/hosts` -> `{"config": {"dns": {"hosts":
    ["<ip> <name>", ...]}}}` — each entry is one space-separated
    string, exactly as `docs.pi-hole.net` community threads describe
    and the OpenAPI `config` schema's own `dns.hosts` example
    (`"192.168.2.123 mymusicbox"`) confirms.
  * `PUT {url}/api/config/dns/hosts/<urlencoded "ip name">` -> 201, no
    body ("Add config array item"). `DELETE` the same path -> 204.
    There is no per-item update; Pi-hole hosts lines are changed by
    deleting the old string and adding the new one.
  * `DELETE {url}/api/auth` (same `X-FTL-SID` header) -> 204 "delete the
    current session" (404 when none is active) — `auth.yaml`, re-read
    2026-09-25 for 1.0.2. A sync opens ONE session and logs it out at
    the end instead of leaving one per call to expire on its own.

AdGuard Home — `openapi/openapi.yaml` @ master, github.com/
AdguardTeam/AdGuardHome, 2026-09-24. `servers: [{url: /control}]`,
`security: [{basicAuth: []}]` (standard HTTP Basic).
  * `GET {url}/control/rewrite/list` -> `RewriteEntry[]`, each
    `{"domain": "<fqdn>", "answer": "<ip-or-cname>", "enabled": bool}`.
  * `POST {url}/control/rewrite/add` body `RewriteEntry` `{"domain":
    "<fqdn>", "answer": "<ip>"}` -> 200.
  * `POST {url}/control/rewrite/delete` body `RewriteEntry` (same
    shape, matched by both fields) -> 200.
  * `PUT {url}/control/rewrite/update` body `{"target": RewriteEntry,
    "update": RewriteEntry}` exists too; this plugin uses delete+add
    uniformly across both backends instead (one code path, one extra
    HTTP call on an update — acceptable at homelab scale).
  AdGuard rewrites carry the full domain per record (no server-side
  suffix expansion the way Pi-hole's `expandHosts` does), so this
  plugin builds `"<name>.<target.domain>"` for every AdGuard call.
  MEASURED against a real AdGuard Home v1.0.2 (2026-12-19, Q279): the list
  of a server with no rewrite is `[]`; an IPv6 answer has the same shape as an
  IPv4 one (`"answer": "2001:db8::10"`) and a name with both has TWO entries
  with the one domain; a delete needs the pair and removes every entry equal on
  (domain, answer) as STRINGS, so the plugin deletes with the address in the
  compressed lower-case form it added it in; the list gives an answer back as
  it was sent (the domain lower-cased, the address not normalized), so the plugin
  compares addresses in the compressed form and leaves a hand-made entry in
  another spelling alone.

Design notes
────────────
**The ledger.** `ds_records` is the only truth this plugin acts on:
`plan_sync()` below only ever proposes removing a name that is IN THE
LEDGER. A record on the remote server that Jen did not create is never
touched, even if it's absent from the desired set and even if the
remote list is fetched and inspected for drift detection. Since 1.1.4
the same holds for an add: a wanted name and address that are already
on the server, and that the ledger does not hold, are somebody's own
record. They are reported as already there, never added and never put
in the ledger, so a later removal cannot reach them.

**Debounce.** `debounce_schedule`/`debounce_ready` model "a touch
pushes a target's fire time `delay_s` out" — repeated touches during a
burst keep pushing it out, coalescing into one sync after the burst
quiets down. They are a model the harness pins, nothing live calls them
(1.1.3 removed the `_debounce_pending` map that used to be fed through
them and never read). The live wiring (`_touch_target`/`_fire_debounced_sync`)
is a plain per-target `threading.Timer`, cancelled and rescheduled on
each touch; no thread is ever created at import or register() time —
only later, from inside a real `subscribe()` callback on Jen's already-
running event dispatcher, so this never fights `create_app()`'s "starts
nothing" rule the way a raw always-on loop would.

**Who may do what (1.0.2).** A target is an ALL-KNOWN object: acting on it needs every
subnet it lists (`target_manageable`), creating or deleting one needs an account that can
see every subnet, and only seeing it and its records is scoped (`target_visible` and a
per-record filter by where each address lives). Every by-id route judges the target's own
subnets, never a value the caller typed.

**Mandatory preview.** A target is created `enabled=0`. The Preview
action runs the planner without applying anything and stamps
`previewed_at`; the Enable toggle refuses (flash, no state change) when
`previewed_at IS NULL` — a target genuinely cannot go live without an
operator having seen what it would do first.

**AAAA records (1.3.0).** A DNS server has one more switch, `publish_ipv6`
("Publish IPv6 (AAAA) records"), off until somebody turns it on and shown
only while IPv6 is on in Jen. With it on, the same planner runs a second
time on the IPv6 names: current IA_NA leases and reservation addresses
(never a delegated prefix, never IA_TA), under the same name rules, the same
scope (an IPv6 subnet counts as the IPv4 subnet it is paired with; one with no
pair is in no server's scope) and the same precedence between a reservation
and a lease. The ledger keeps one row per (server, name, family), so a name
may have an A and an AAAA record, and removal still comes only from the ledger,
family by family: an AAAA record Jen did not write is never changed or removed.
Where a client holds several IPv6 addresses under one name, the reservation's
first address wins, else the lease with the lowest address. Turning the switch
off removes the AAAA records Jen wrote at the next sync, as turning a source off
removes its A records. While IPv6 is off in Jen the IPv6 sources are not read
and the AAAA records already written are left as they are.
"""

import contextlib
import ipaddress
import json
import logging
import os as _os
import re
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from jen.plugin_api import in_placeholders, is_admin_or_above, require_write

logger = logging.getLogger(__name__)

PLUGIN_ID = "dns-sync"

bp = Blueprint(
    "dns_sync",
    __name__,
    template_folder="templates",
    root_path=_os.path.dirname(_os.path.abspath(__file__)),
    url_prefix="/network/dns-sync",
)

_KINDS = ("pihole", "adguard")
_SOURCES = ("leases", "reservations", "ipam")
_FAMILIES = (4, 6)
# (1.3.0, BU2) What each source is called in the sentence that names the one that failed.
_SOURCE_NAMES = {
    "leases": "Kea's leases",
    "reservations": "Kea's reservations",
    "ipam": "IPAM's entries",
    "leases6": "Kea's IPv6 leases",
    "reservations6": "Kea's IPv6 reservations",
}
_NOT_THE_LIST = (
    "{server} answered, but not with its list of local DNS records, so nothing was changed. Check the server's address."
)
_IPV6_OFF_NOTE = "IPv6 is off in Jen; AAAA records are left as they are."
_LEDGER_WRITE_FAILED = "The sync ledger could not be written, so what this sync added or removed may not be recorded; the details are in Jen's log."
_SCOPE_INVALID = (
    "This server's saved subnet selection could not be read. Open the server, choose its subnets again and save."
)

_HTTP_TIMEOUT_S = 10
_DEBOUNCE_DELAY_S = 10
_ALERT_COOLDOWN_S = 3600

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_PIHOLE_HOSTS_LINE_RE = re.compile(r"^(\S+)\s+(\S+)$")

_EVENT_KINDS = (
    "lease.new",
    "lease.expired",
    "lease.hostname_changed",
    "lease.ip_changed",
    "reservation.added",
    "reservation.changed",
    "reservation.deleted",
)


class _SyncError(Exception):
    pass


class _SourceFailed(Exception):
    """(1.2.0) Kea's leases or its reservations (1.2.1: or IPAM Lite's entries) could not be read. Never an empty source: the
    planner removes every record of Jen's that is not in the desired set, so "could not read" taken for "none" would empty the
    DNS server. (1.3.0) `str(failed)` is the key of the source that failed (`_SOURCE_NAMES`), so the sentence can say which."""


class _LedgerWriteFailed(Exception):
    """(1.3.0) A write to the sync ledger failed. Never swallowed: the records are on the DNS server and the ledger is what says
    they are Jen's, so the sync is a failed sync with its own sentence."""


class _ScopeInvalid(Exception):
    """(1.2.1) The DNS server's saved subnet selection could not be read. Not a `_SourceFailed`: it has its own sentence."""


# ── Pure: name normalisation, the planner, the Pi-hole line format ─────────────


def source_failed_text(source):
    """Pure: (1.3.0, BU2) the sentence for a sync that stopped because ONE source could not be read, naming it. A key that is not
    one of `_SOURCE_NAMES` is named as a source Jen could not read, never printed."""
    what = _SOURCE_NAMES.get(source, "one of its sources")
    return f"Jen could not read {what}, so nothing was changed; the details are in Jen's log."


def ip_family(text):
    """Pure: 4 or 6 for an IPv4 or an IPv6 address written as `text`, None for anything else (a CNAME answer, junk)."""
    try:
        return ipaddress.ip_address(str(text).strip()).version
    except ValueError:
        return None


def canonical_ip(text):
    """Pure: the form an address is stored and compared in. An IPv6 address is the compressed lower-case form with no scope
    and no brackets; an IPv4 address and anything that is not an address are returned as they are."""
    raw = str(text)
    try:
        addr = ipaddress.IPv6Address(raw.strip())
    except ValueError:
        return raw
    return addr.compressed


def is_mapped(text):
    """Pure (1.3.4): True for an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`). It is an IPv4 address, no AAAA record, and its
    text differs between releases of Python, so it is never stored."""
    try:
        return ipaddress.IPv6Address(str(text).strip()).ipv4_mapped is not None
    except ValueError:
        return False


def normalize_name(raw):
    """Pure: an RFC-1123 DNS label -> (name, None) | (None, reason).
    Lower-cases and maps '_' to '-' (a common hostname habit that isn't
    valid DNS); anything that still doesn't fit a single label after
    that is refused rather than mangled further."""
    s = (raw or "").strip().lower().replace("_", "-")
    if not s:
        return None, "empty hostname"
    if not _LABEL_RE.match(s):
        return None, f"{raw!r} is not a valid DNS label"
    return s, None


def dedupe_names(candidates):
    """Pure: [(ip, name)] -> [(ip, name)] with same-name collisions across DIFFERENT ips suffixed -2, -3, ... deterministically.
    Candidates that already share both ip and name are left as plain duplicates; callers building from a dict never produce those.

    The rule (1.3.2): the lowest ip of a name (ascending, as numbers) keeps the bare name, as before. Every other ip of that name gets
    `name-N` for the smallest N from 2 up that is free. A name is not free when it is the bare name some candidate typed (a client that
    typed `nas-2` keeps `nas-2`) or a final name already given to another ip. Names are taken in sorted order so the answer does not depend
    on the order of the input. So `nas`, `nas`, `nas-2` gives `nas`, `nas-3`, `nas-2`, and with no such typed name it is `nas`, `nas-2`,
    `nas-3` as in every release before. 1.3.1 and earlier gave `nas-2` to two ips in that case."""
    by_name: dict[str, list[str]] = {}
    for ip, name in candidates:
        by_name.setdefault(name, []).append(ip)
    taken = set(by_name)  # every typed name is its first holder's final name
    suffix_for = {}
    for name in sorted(by_name):
        ordered = sorted(set(by_name[name]), key=lambda s: ipaddress.ip_address(s))
        n = 2
        for ip in ordered[1:]:
            while f"{name}-{n}" in taken:
                n += 1
            taken.add(f"{name}-{n}")
            suffix_for[(name, ip)] = f"{name}-{n}"
            n += 1
    return [(ip, suffix_for.get((name, ip), name)) for ip, name in candidates]


def build_desired(sources_enabled, leases, reservations, ipam_entries):
    """Pure: merge candidate lists (each `[{"ip", "hostname"}]`) from up
    to three sources into one `{ip: (raw_hostname, source)}`. When the
    same ip appears in more than one enabled source, priority is
    reservation > lease > ipam — a reservation is the operator's own
    stated intent for that address, so it wins; applied by iterating
    lowest-priority first so a later source's assignment overwrites an
    earlier one. `source` is carried through so the ledger can record
    where each record actually came from."""
    out = {}
    if "ipam" in sources_enabled:
        for e in ipam_entries:
            if e.get("hostname"):
                out[e["ip"]] = (e["hostname"], "ipam")
    if "leases" in sources_enabled:
        for e in leases:
            if e.get("hostname"):
                out[e["ip"]] = (e["hostname"], "lease")
    if "reservations" in sources_enabled:
        for e in reservations:
            if e.get("hostname"):
                out[e["ip"]] = (e["hostname"], "reservation")
    return out


def normalize_desired(raw_desired):
    """Pure: `{ip: (raw_hostname, source)}` -> (`{name: (ip, source)}`,
    `[(ip, raw, reason)]` skipped). Chains normalize_name then
    dedupe_names — the one call site both routes below actually use."""
    normalized = []  # [(ip, name)]
    source_by_ip = {}
    skipped = []
    for ip, (raw, source) in raw_desired.items():
        name, reason = normalize_name(raw)
        if name is None:
            skipped.append((ip, raw, reason))
            continue
        normalized.append((ip, name))
        source_by_ip[ip] = source
    deduped = dedupe_names(normalized)
    return {name: (ip, source_by_ip[ip]) for ip, name in deduped}, skipped


_SHARED_NAME = "its name is shared by more than one client and this address cannot be matched to the client the A record of that name is for"


def _mac_key(value):
    """Pure: a hardware address as the text two sources are compared on (capitals, no separators); "" when there is none."""
    return "".join(ch for ch in str(value or "").upper() if ch in "0123456789ABCDEF")


def duid_mac(duid_hex):
    """Pure: (1.3.2) the hardware address a DUID-LL (type 3) or a DUID-LLT (type 1) carries, for an Ethernet link layer and a
    six-byte address, as 12 capital hex digits; "" for every other DUID (a DUID-EN, a DUID-UUID, a short or odd one)."""
    text = (duid_hex or "").strip().upper()
    if len(text) % 2 or any(ch not in "0123456789ABCDEF" for ch in text):
        return ""
    if text.startswith("0003") and len(text) == 4 + 4 + 12 and text[4:8] == "0001":
        return text[8:]
    if text.startswith("0001") and len(text) == 4 + 4 + 8 + 12 and text[4:8] == "0001":
        return text[16:]
    return ""


def decide_aaaa_names(a_pairs, a_macs, v6_pairs, v6_macs):
    """Pure: (1.3.1) the AAAA names, decided with the A half so that one name is one client. `a_pairs` and `v6_pairs` are `[(ip, normalized
    name)]`, `a_macs` and `v6_macs` `{ip: MAC}` for the candidates whose client's hardware address is known (a MAC is never read out of a
    DUID). The A half is what `dedupe_names` makes of `a_pairs`, as before. An AAAA address whose MAC is the MAC of an A candidate of that
    name takes that A record's final name (`nas-2` too). One that cannot be matched keeps the bare name only when nobody else could be meant
    by it: at most one A address, one AAAA address, and no two different known MACs. Otherwise it is skipped with a reason, never suffixed
    on its own. (1.3.2) The same holds for the FINAL names: an AAAA address that matched no A candidate of its own name, and whose name is
    the final name the A half gave to another client (a suffix, `nasr-2`), is skipped unless its MAC is that client's. Returns `([(ipv6, final name)], [(ipv6, name, reason)])`."""
    a_final = {ip: name for (ip, _base), (_ip, name) in zip(a_pairs, dedupe_names(a_pairs), strict=True)}
    a_by_final = {}  # (1.3.2) the A addresses that END UP with each final name
    for a_ip, a_name in a_final.items():
        a_by_final.setdefault(a_name, set()).add(a_ip)
    a_by_name, v6_by_name = {}, {}
    for ip, name in a_pairs:
        a_by_name.setdefault(name, set()).add(ip)
    for ip, name in v6_pairs:
        v6_by_name.setdefault(name, set()).add(ip)
    out, skipped, used = [], [], set()
    for ip, name in sorted(v6_pairs, key=lambda pair: ipaddress.ip_address(pair[0])):
        mac = _mac_key(v6_macs.get(ip))
        held = sorted(a_by_name.get(name, ()), key=ipaddress.ip_address)
        # (1.3.2) an A address that ended with this name by a suffix typed by another client (`nasr-2`) is not "of this name"
        owners = sorted(a_by_final.get(name, set()) - set(held), key=ipaddress.ip_address)
        mine = [a for a in held + owners if mac and _mac_key(a_macs.get(a)) == mac]
        if mine:
            final = a_final[mine[0]]
        elif owners or (
            len(held) > 1
            or len(v6_by_name[name]) > 1
            or any(mac and _mac_key(a_macs.get(a)) not in ("", mac) for a in held)
        ):
            skipped.append((ip, name, _SHARED_NAME))
            continue
        else:
            final = name
        if final in used:  # two AAAA addresses of one client under one name: the lowest address is the record
            skipped.append((ip, name, _SHARED_NAME))
            continue
        used.add(final)
        out.append((ip, final))
    return out, skipped


def plan_sync(desired, ledger, remote):
    """Pure. `desired` and `ledger` are `{name: ip}`; `remote` is the SET of
    `(name, ip)` pairs the server holds (a name may have several records).
    Returns `{"add": [(name, ip)], "update": [(name, ip)], "remove": [name],
    "present": [(name, ip)]}`.

    The foreign-record invariant: `remove` is built ONLY from names in
    `ledger` (Jen's own history for this target) — `remote` is never
    iterated for removals, so a record Jen never created (present in
    `remote`, absent from `ledger`) can never appear in `remove` no matter
    what it contains.

    v1.1.4 — the same invariant for an ADD. A wanted pair that is already on
    the server and that the ledger does not hold as that pair was put there
    by someone else: it is `present`, never added and never written to the
    ledger. Adding it made the ledger claim a record Jen did not create;
    AdGuard Home appends a duplicate and later deletes every equal entry, so
    the removal took the operator's own record with it, and Pi-hole refuses
    the duplicate on every sync. When the ledger holds the name at an OLDER
    address, Jen's own old record is removed and the pair on the server is
    left alone. `remote` as pairs also means a second record somebody made
    for a name Jen manages is not read as Jen's record having changed."""
    add, update, remove, present = [], [], [], []
    for name, ip in desired.items():
        on_server = (name, ip) in remote
        if name not in ledger:
            (present if on_server else add).append((name, ip))
        elif ledger[name] != ip:
            if on_server:
                remove.append(name)
                present.append((name, ip))
            else:
                update.append((name, ip))
        elif not on_server:
            update.append((name, ip))
    remove.extend(name for name in ledger if name not in desired)
    return {"add": add, "update": update, "remove": remove, "present": present}


def parse_pihole_hosts_line(line):
    """Pure: `"<ip> <name>"` -> `(ip, name)` | `None` if malformed or
    the ip isn't a valid IPv4 or IPv6 address. (1.3.0) An IPv6 address comes back
    in the compressed lower-case form (`canonical_ip`), so it compares equal with
    the one the plan holds. BUILT FROM DOCUMENTATION, never run against a real
    Pi-hole: Pi-hole's `dns.hosts` entries are hosts-file lines (`"<ip> <name>"`),
    and a hosts-file line takes an IPv6 address as it takes an IPv4 one."""
    m = _PIHOLE_HOSTS_LINE_RE.match((line or "").strip())
    if not m:
        return None
    ip, name = m.group(1), m.group(2)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return (addr.compressed if addr.version == 6 else ip), name


def format_pihole_hosts_line(ip, name):
    """Pure: the inverse of parse_pihole_hosts_line."""
    return f"{ip} {name}"


def pihole_hosts_value_path(ip, name):
    """Pure: the URL-encoded `{value}` path segment for the Pi-hole
    `config_elem_value` add/delete endpoints."""
    return urllib.parse.quote(format_pihole_hosts_line(ip, name), safe="")


def adguard_fqdn(name, domain):
    """Pure: the full domain AdGuard rewrites need (no server-side
    suffix expansion the way Pi-hole's expandHosts has)."""
    return f"{name}.{domain}"


def unbound_export(records, domain, records6=None):
    """Pure: Unbound `local-data:` lines for `{name: ip}`, one A record
    per ledger entry, sorted by name for a stable diff-able download.
    (1.3.0) `records6` is the same for the AAAA records; a name with both
    has its A line and then its AAAA line. Without it the file is the
    1.2.1 one, byte for byte."""
    lines = [(name, 0, f'local-data: "{name}.{domain}. IN A {ip}"') for name, ip in records.items()]
    lines += [(name, 1, f'local-data: "{name}.{domain}. IN AAAA {ip}"') for name, ip in (records6 or {}).items()]
    lines = [line for _name, _kind, line in sorted(lines)]
    return ("\n".join(lines) + "\n") if lines else ""


def debounce_schedule(pending, target_id, now, delay_s=_DEBOUNCE_DELAY_S):
    """Pure: `pending` (`{target_id: fire_at}`) with `target_id`'s fire
    time pushed to `now + delay_s`. A burst of touches inside the delay
    window keeps pushing it further out — the sync only actually fires
    once the burst has been quiet for `delay_s`."""
    out = dict(pending)
    out[target_id] = now + timedelta(seconds=delay_s)
    return out


def debounce_ready(pending, now):
    """Pure: (ready_ids, remaining_pending) split by fire time <= now.
    `ready_ids` is sorted for deterministic test assertions."""
    ready = sorted(tid for tid, at in pending.items() if at <= now)
    remaining = {tid: at for tid, at in pending.items() if at > now}
    return ready, remaining


def _split_url(url):
    """Pure: `(scheme_and_slashes, authority, rest)` of `url`, splitting on text alone (no parser to raise on a
    malformed address). `authority` ends at the first `/`, `?` or `#`."""
    text = url or ""
    head, sep, tail = text.partition("://")
    if not sep:
        head, tail = "", text
    else:
        head += sep
    cut = len(tail)
    for ch in "/?#":
        at = tail.find(ch)
        if at != -1:
            cut = min(cut, at)
    return head, tail[:cut], tail[cut:]


def url_has_userinfo(url):
    """Pure: does the URL carry `user:pass@` (or `user@`) in front of its host? A target's credential belongs in the
    password field, which is stored encrypted; the URL column is plain text and is printed on the page."""
    return "@" in _split_url(url)[1]


def display_url(url):
    """Pure: `url` with any userinfo removed, for the page. A target saved before 1.1.3 may still hold one in its
    row; it is never shown."""
    head, authority, rest = _split_url(url)
    if "@" not in authority:
        return url
    return head + authority.rsplit("@", 1)[1] + rest


def resolve_subnet_ids(selected, accessible):
    """Pure: what gets stored in `ds_targets.subnet_ids` at save time.
    `selected=None` means "all accessible to me" — resolved to the
    explicit list NOW, not re-derived at sync time (a periodic job has
    no "current user" to re-derive it against). An explicit `selected`
    is intersected with `accessible` so a target can never be saved
    scoped to a subnet its creator couldn't see."""
    if selected is None:
        return sorted(accessible)
    return sorted(set(selected) & set(accessible))


def normalize_domain(raw):
    """Pure: the domain suffix a target appends to every name -> (domain,
    None) | (None, reason). Blank means the default `lan`. Every dot-separated
    part must be a DNS label (the same rule host labels obey) and the whole
    thing must fit `ds_targets.domain` (VARCHAR(63)); the old code cut the
    text at 63 characters and stored whatever was left, so `lan; rm -rf` or
    `a..b` went straight into a record name and an AdGuard rewrite."""
    s = (raw or "").strip().lower().strip(".")
    if not s:
        return "lan", None
    if len(s) > 63:
        return None, "the domain suffix is longer than 63 characters"
    for label in s.split("."):
        if not _LABEL_RE.match(label):
            return None, f"{raw!r} is not a valid domain suffix (letters, digits and hyphens, dot-separated)"
    return s, None


def target_visible(subnet_ids, can):
    """Pure: may this caller SEE that a target exists and read its records?
    `can(subnet_id)` is the caller's own subnet predicate, `can(None)` is True
    only for an unrestricted caller. Any one accessible subnet is enough to see
    the target; the record list is still filtered row by row."""
    if can(None):
        return True
    return any(can(sid) for sid in subnet_ids)


def target_manageable(subnet_ids, can):
    """Pure: may this caller ACT on the target (preview, enable, pause)? A DNS
    Sync target is an all-known object: it pushes the names of EVERY subnet it
    lists, so acting on it needs every one of them. A target that lists no
    subnet at all is the unrestricted caller's."""
    if not subnet_ids:
        return bool(can(None))
    return all(can(sid) for sid in subnet_ids)


def apply_plan(plan, ledger, source_by_name, add_fn, remove_fn):
    """Impure only through the two callables. Carries out `plan_sync`'s plan and
    reports what was DELIVERED: `(upserts [(name, ip, source)], removes [name],
    errors [str])`.

    An update is a removal of the record the ledger holds (the old IP) followed
    by the add of the new one. Pi-hole keeps every `"ip name"` line it is given
    and AdGuard every rewrite, so adding alone left the stale record answering
    next to the new one, and the ledger — by then holding the new IP — could
    never clean it. If the removal fails the add is NOT attempted (the ledger
    still says what is on the server); if the removal succeeded and the add
    failed, the name is reported removed so the ledger row goes and the next
    sync retries a plain add."""
    upserts, removes, errors = [], [], []
    for name, ip in plan["add"]:
        try:
            add_fn(name, ip)
            upserts.append((name, ip, source_by_name.get(name, "lease")))
        except _SyncError as e:
            errors.append(f"{name}: {e}")
    for name, ip in plan["update"]:
        old_ip = ledger.get(name)
        if old_ip and old_ip != ip:
            try:
                remove_fn(name, old_ip)
                removes.append(name)
            except _SyncError as e:
                errors.append(f"{name}: {e}")
                continue
        try:
            add_fn(name, ip)
            upserts.append((name, ip, source_by_name.get(name, "lease")))
        except _SyncError as e:
            errors.append(f"{name}: {e}")
    for name in plan["remove"]:
        try:
            remove_fn(name, ledger.get(name))
            removes.append(name)
        except _SyncError as e:
            errors.append(f"{name}: {e}")
    return upserts, removes, errors


# ── DB helpers (same shape as every other bundled plugin) ──────────────────────


def _get_db():
    from jen.plugin_api import get_jen_db

    return get_jen_db()


def _leases4_of_subnet(subnet_id):
    from jen.plugin_api import leases4_of_subnet

    return leases4_of_subnet(subnet_id)


def _reservations4():
    from jen.plugin_api import reservations4

    return reservations4()


def _subnet_map():
    from jen.plugin_api import subnet_map

    return subnet_map()


def _subnet6_map():
    """(1.3.0) Jen's IPv6 subnets, `{id: {"name", "cidr", "paired_subnet4_id"}}`. What is configured, whether or not IPv6 is on. A
    map that could not be had is `{}`, which attributes no IPv6 address to any subnet: an address in no subnet is for an account
    that can see every subnet only, so a failure here shows less, never more."""
    try:
        from jen.plugin_api import subnet6_map

        return subnet6_map()
    except Exception as e:
        logger.warning(f"DNS Sync: the IPv6 subnet map could not be read: {type(e).__name__}")
        return {}


def _ipv6_enabled():
    from jen.plugin_api import ipv6_enabled

    return ipv6_enabled()


def _leases6():
    from jen.plugin_api import leases6

    return leases6()


def _reservations6():
    from jen.plugin_api import reservations6

    return reservations6()


def _accessible_subnets():
    from jen.plugin_api import get_accessible_subnet_map

    return get_accessible_subnet_map()


_VIEWER_MESSAGE = "Viewers can look at DNS Sync but not change it."


def _can(subnet_id):
    """The session user's subnet predicate — `plugin_api.can_access_subnet`, so
    `_can(None)` is True only for an unrestricted user (v5.65.2). Kept as one
    function so the tests and the pure helpers above take it as a parameter."""
    from jen.plugin_api import can_access_subnet

    return can_access_subnet(subnet_id)


def _all_subnets_user():
    return _can(None)


def _ipv6_is_on():
    """(1.3.0) Is IPv6 on in Jen? A page and a form ask this and nothing else IPv6: a question that cannot be answered is "off"."""
    try:
        return bool(_ipv6_enabled())
    except Exception as e:
        logger.warning(f"DNS Sync: could not ask whether IPv6 is on: {type(e).__name__}")
        return False


def _target_subnets(target):
    raw = target.get("subnet_ids") or "[]"
    try:
        return [int(v) for v in (json.loads(raw) if isinstance(raw, str) else raw)]
    except (TypeError, ValueError):
        return []


def _derive_subnet_id(ip, subnet_map, subnet6_map=None):
    """Pure-in-spirit (no I/O) but kept near its only caller: the Kea
    subnet id whose CIDR contains `ip`, or None. (1.3.0) An IPv6 address is
    attributed to the IPv4 subnet its IPv6 subnet is paired with (the longest
    prefix that contains it): an IPv6 subnet id is not an IPv4 one, so the
    stored number is always an IPv4 subnet's. No pair, no IPv6 map or no
    subnet is None: for an account that can see every subnet only."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if addr.version == 6:
        return paired_subnet4_of(addr, subnet6_map)
    for sid, info in subnet_map.items():
        try:
            if addr in ipaddress.IPv4Network(info["cidr"], strict=False):
                return sid
        except ValueError:
            continue
    return None


def paired_subnet4_of(addr, subnet6_map):
    """Pure: the IPv4 subnet id the IPv6 subnet that holds `addr` (an `IPv6Address`) is paired with, or None: no IPv6 map, no subnet
    that holds it, or one with no pair. Where two prefixes hold it, the longer one decides."""
    best = None
    for info in (subnet6_map or {}).values():
        try:
            net = ipaddress.IPv6Network(info["cidr"], strict=False)
        except (KeyError, ValueError):
            continue
        if addr in net and (best is None or net.prefixlen > best[0]):
            best = (net.prefixlen, info.get("paired_subnet4_id"))
    if best is None or best[1] is None:
        return None
    return int(best[1])


def pair_of_subnet6(subnet6_id, subnet6_map):
    """Pure: the IPv4 subnet id an IPv6 subnet id is paired with, or None (no such subnet, or no pair)."""
    try:
        info = (subnet6_map or {}).get(int(subnet6_id))
    except (TypeError, ValueError):
        return None
    if not info or info.get("paired_subnet4_id") is None:
        return None
    return int(info["paired_subnet4_id"])


def _audit(action, target, detail):
    try:
        from jen.plugin_api import audit

        audit(action, target, detail)
    except Exception as e:
        logger.error(f"DNS Sync: audit failed: {e}")


# ── Source queries (impure DB reads, filtered to a target's own subnet scope) ──


def _leases_for_subnets(subnet_ids):
    if not subnet_ids:
        return []
    try:
        rows = []
        for sid in subnet_ids:
            for row in _leases4_of_subnet(sid):
                if row.get("hostname"):
                    rows.append(
                        {
                            "ip": row["ip"],
                            "hostname": row["hostname"],
                            "subnet_id": row["subnet_id"],
                            "mac": row.get("mac_hex") or "",
                        }
                    )
        return rows
    except Exception as e:
        logger.warning(f"DNS Sync: lease source failed: {e}")
        raise _SourceFailed("leases") from e


def _reservations_for_subnets(subnet_ids):
    if not subnet_ids:
        return []
    try:
        wanted = {int(s) for s in subnet_ids}
        rows = []
        for row in _reservations4():
            if not row.get("ip") or not row.get("hostname"):
                continue
            if row.get("subnet_id") is None or int(row["subnet_id"]) not in wanted:
                continue
            # (1.3.1) the identifier is a hardware address only for type 0; a DUID, a circuit id, a client id or a flex id names no MAC
            mac = row.get("ident_hex") or "" if row.get("ident_type") == 0 else ""
            rows.append({"ip": row["ip"], "hostname": row["hostname"], "subnet_id": row["subnet_id"], "mac": mac})
        return rows
    except Exception as e:
        logger.warning(f"DNS Sync: reservation source failed: {e}")
        raise _SourceFailed("reservations") from e


def _is_missing_table(error):
    """Pure: True when `error` is MySQL/MariaDB's "table does not exist" (1146), however the driver carries the code."""
    args = getattr(error, "args", ())
    code = args[0] if args else None
    return code == 1146 or getattr(error, "errno", None) == 1146


def _is_unknown_column(error):
    """Pure: True when `error` is MySQL/MariaDB's "unknown column" (1054), however the driver carries the code."""
    args = getattr(error, "args", ())
    code = args[0] if args else None
    return code == 1054 or getattr(error, "errno", None) == 1054


def _ipam_for_subnets(subnet_ids):
    """IPAM Lite's IPv4 entries for these IPv4 subnets. `[]` only when IPAM Lite is not installed (its table does not exist);
    any other failure is `_SourceFailed`, never an empty source (the planner removes what is not wanted).

    1.3.3 - from IPAM Lite 1.10.0 the table also holds entries of IPv6 subnets, whose ids are a numbering of their own: an entry of
    IPv6 subnet 1 is not one of IPv4 subnet 1, and its address is no A record. The read names `family = 4`. An IPAM Lite before
    1.10.0 has no such column and holds IPv4 only, so there the read is the one it always was."""
    if not subnet_ids:
        return []
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            try:
                cur.execute(
                    f"SELECT ip, label AS hostname, subnet_id FROM ipam_static_entries "  # nosec B608 - only `%s` placeholders are interpolated; every value is bound
                    f"WHERE subnet_kind='kea' AND family=4 AND entry_status IN ('static','planned') "
                    f"AND label IS NOT NULL AND label != '' AND subnet_id IN ({in_placeholders(subnet_ids)})",
                    tuple(subnet_ids),
                )
            except Exception as e:
                if not _is_unknown_column(e):
                    raise
                cur.execute(
                    f"SELECT ip, label AS hostname, subnet_id FROM ipam_static_entries "  # nosec B608 - only `%s` placeholders are interpolated; every value is bound
                    f"WHERE subnet_kind='kea' AND entry_status IN ('static','planned') "
                    f"AND label IS NOT NULL AND label != '' AND subnet_id IN ({in_placeholders(subnet_ids)})",
                    tuple(subnet_ids),
                )
            return cur.fetchall()
    except Exception as e:
        if _is_missing_table(e):
            return []  # IPAM Lite is not installed, or its table is not yet migrated
        logger.warning(f"DNS Sync: IPAM source failed: {type(e).__name__}")
        raise _SourceFailed("ipam") from e
    finally:
        if db:
            db.close()


def _lease_name_key(hostname):
    """Pure: the text two leases of one client are grouped under: the name the sync would give it (an unusable name is its own text)."""
    name, _why = normalize_name(hostname)
    return name or str(hostname).strip().lower()


def pick_candidates6(leases, reservations, wanted, subnet6_map, macs=None):
    """Pure: (1.3.0) the IPv6 candidates of one DNS server as `(lease entries, reservation entries)`, each entry `{"ip", "hostname",
    "subnet_id"}` with `ip` in the compressed form and `subnet_id` the IPv4 subnet the entry's IPv6 subnet is paired with.

    `leases` are the rows of `plugin_api.leases6()`, `reservations` the rows of `plugin_api.reservations6()` (either may be None: a
    source the server does not use). `wanted` is the set of IPv4 subnet ids the server's scope lists. An entry is in the scope when
    its IPv6 subnet's pair is in it; a subnet with no pair, a global reservation and an unknown subnet are in no scope.

    Leases: only an address (`IA_NA`; never a delegated prefix and never a temporary address) that has a hostname. A client (a
    DUID) that holds several addresses under one name is ONE candidate, its lowest address. A client that also holds a reservation
    under that name is the reservation's candidate alone (its first address): a reservation of a DUID or of a hardware address
    that Kea captured links the two. Reservations: only an address (never a prefix), the first one a reservation lists.

    (1.3.1) `macs`, when a dict is given, is filled with `{ip: MAC}` for each entry returned whose client's hardware address is known: a
    lease's, when kea-dhcp6 captured it, and a reservation's, when it is by hardware address (or when a lease of the client that holds it
    carries one). (1.3.2) A lease with no captured hardware address has the one its DUID-LL or DUID-LLT carries (`duid_mac`); a DUID-EN
    or DUID-UUID gives none, and a captured hardware address always wins over the DUID's. The entries themselves are as in 1.3.0."""
    wanted = {int(v) for v in wanted}
    macs = {} if macs is None else macs
    res_entries, res_links, res_by_link = [], {}, {}
    for row in reservations or []:
        sid = row.get("subnet_id")
        pair = pair_of_subnet6(sid, subnet6_map) if sid is not None else None
        if pair is None or pair not in wanted:
            continue
        hostname = row.get("hostname") or ""
        addresses = [a for a in (row.get("addresses") or ()) if ip_family(a) == 6 and not is_mapped(a)]
        if not hostname or not addresses:
            continue
        entry = {"ip": canonical_ip(addresses[0]), "hostname": hostname, "subnet_id": pair}
        res_entries.append(entry)
        ident = (row.get("ident_hex") or "").upper()
        if ident and row.get("ident_type") == 0:
            macs[entry["ip"]] = ident
        if ident and row.get("ident_type") in (0, 1):
            res_links.setdefault((row["ident_type"], ident), set()).add(_lease_name_key(hostname))
            res_by_link.setdefault((row["ident_type"], ident, _lease_name_key(hostname)), entry)
    groups = {}
    for row in leases or []:
        if row.get("lease_type") != "IA_NA" or not row.get("hostname") or ip_family(row.get("address")) != 6:
            continue
        if is_mapped(row["address"]):
            continue
        pair = pair_of_subnet6(row.get("subnet_id"), subnet6_map)
        if pair is None or pair not in wanted:
            continue
        address = ipaddress.IPv6Address(str(row["address"]).strip())
        duid = (row.get("duid_hex") or "").upper()
        # (1.3.2) the hardware address kea-dhcp6 captured wins; with none, the one a DUID-LL or DUID-LLT carries
        mac = (row.get("mac_hex") or "").upper() or duid_mac(duid)
        name_key = _lease_name_key(row["hostname"])
        # a lease with no DUID is its own client
        client = duid or f"address:{address.compressed}"
        held = groups.get((client, name_key))
        if held is None or address < held["address"]:
            groups[(client, name_key)] = {
                "address": address,
                "hostname": row["hostname"],
                "subnet_id": pair,
                "duid": duid,
                "mac": mac,
                "name_key": name_key,
            }
    lease_entries = []
    for held in groups.values():
        linked = (held["name_key"] in res_links.get((1, held["duid"]), ()) if held["duid"] else False) or (
            held["name_key"] in res_links.get((0, held["mac"]), ()) if held["mac"] else False
        )
        if linked:
            # the reservation stands for this client; the hardware address Kea captured on its lease is the reservation's too
            for link in ((1, held["duid"]), (0, held["mac"])):
                entry = res_by_link.get((*link, held["name_key"])) if link[1] else None
                if entry is not None and held["mac"]:
                    macs.setdefault(entry["ip"], held["mac"])
            continue
        lease_entries.append(
            {"ip": held["address"].compressed, "hostname": held["hostname"], "subnet_id": held["subnet_id"]}
        )
        if held["mac"]:
            macs[held["address"].compressed] = held["mac"]
    lease_entries.sort(key=lambda e: (ipaddress.IPv6Address(e["ip"]), e["hostname"]))
    return lease_entries, res_entries


def _sources6_for_subnets(subnet_ids, sources, macs=None):
    """(1.3.0) The IPv6 lease and reservation candidates for a server's scope, read through Jen. A source that could not be read is
    `_SourceFailed("leases6")` or `_SourceFailed("reservations6")`, never an empty one (a raise from Jen's door includes kea-dhcp6
    not answering, a part of its store not read, and IPv6 being switched off while the sync ran). A source the server does not
    use is not read."""
    leases = reservations = None
    if "leases" in sources:
        try:
            leases = _leases6()
        except Exception as e:
            logger.warning(f"DNS Sync: IPv6 lease source failed: {type(e).__name__}")
            raise _SourceFailed("leases6") from e
    if "reservations" in sources:
        try:
            reservations = _reservations6()
        except Exception as e:
            logger.warning(f"DNS Sync: IPv6 reservation source failed: {type(e).__name__}")
            raise _SourceFailed("reservations6") from e
    return pick_candidates6(leases, reservations, subnet_ids, _subnet6_map(), macs)


def _target_subnets_strict(target):
    """The saved subnet scope as a list of ints, or `_ScopeInvalid`. Valid is a JSON list (or a list) whose every element is an
    int that is not a bool, or a string of digits; `[]` is valid and means no subnet. `_target_subnets` tolerates anything and
    answers `[]`, which is fine for a page that only shows, and wrong for a sync: it would read as "wants nothing" and remove
    every record."""
    raw = target.get("subnet_ids")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError as e:
            raise _ScopeInvalid("subnet_ids") from e
    if not isinstance(raw, list):
        raise _ScopeInvalid("subnet_ids")
    out = []
    for v in raw:
        if isinstance(v, bool):
            raise _ScopeInvalid("subnet_ids")
        if isinstance(v, int):
            out.append(v)
        elif isinstance(v, str) and v.isascii() and v.isdigit():
            out.append(int(v))
        else:
            raise _ScopeInvalid("subnet_ids")
    return out


def _desired_for_target(target, identity=None):
    """(desired `{name: ip}`, source_by_name `{name: source}`, skipped). Raises `_ScopeInvalid` for a saved scope that cannot be
    read and `_SourceFailed` for a source that could not be read.

    (1.3.1) `identity`, when a dict is given, is filled with what the AAAA half needs to decide a name with this one:
    `{"pairs": [(ip, normalized name)], "macs": {ip: MAC}}` of the A candidates, from the lists read here (nothing is read twice)."""
    subnet_ids = _target_subnets_strict(target)
    sources = set((target.get("sources") or "").split(",")) & set(_SOURCES)
    leases = (
        _leases_for_subnets(subnet_ids) if "leases" in sources else []
    )  # a source the server does not use is not read
    reservations = _reservations_for_subnets(subnet_ids) if "reservations" in sources else []
    raw = build_desired(
        sources,
        leases,
        reservations,
        _ipam_for_subnets(subnet_ids) if "ipam" in sources else [],
    )
    if identity is not None:
        macs = {}
        for entry in leases + reservations:
            # an address reserved to a client is leased to that client: a reservation with no hardware address keeps the lease's
            if entry.get("hostname") and (entry.get("mac") or entry["ip"] not in macs):
                macs[entry["ip"]] = entry.get("mac") or ""
        identity["pairs"] = [
            (ip, name) for ip, (hostname, _source) in raw.items() if (name := normalize_name(hostname)[0])
        ]
        identity["macs"] = {ip: mac for ip, mac in macs.items() if mac}
    desired_with_source, skipped = normalize_desired(raw)
    desired = {name: ip for name, (ip, _source) in desired_with_source.items()}
    source_by_name = {name: source for name, (_ip, source) in desired_with_source.items()}
    return desired, source_by_name, skipped


def _desired6_for_target(target, a_identity=None):
    """(1.3.0) The same as `_desired_for_target` for the AAAA records: (desired `{name: ipv6}`, source_by_name, skipped). Only for a
    server whose switch is on and while IPv6 is on in Jen (the caller asks). Raises `_ScopeInvalid` and `_SourceFailed` likewise.

    (1.3.1) A name is decided once for both families (`decide_aaaa_names`): `a_identity` is what `_desired_for_target` filled
    (read here when the caller has none). An address that cannot be matched to the client the A record of its name is for is in
    `skipped`, with the reason, and is wanted no more: a record Jen published for it is removed through the ledger."""
    if a_identity is None:
        a_identity = {}
        _desired_for_target(target, a_identity)
    subnet_ids = _target_subnets_strict(target)
    sources = set((target.get("sources") or "").split(",")) & set(_SOURCES)
    macs6 = {}
    lease_entries, reservation_entries = _sources6_for_subnets(subnet_ids, sources, macs6)
    raw = build_desired(sources - {"ipam"}, lease_entries, reservation_entries, [])
    v6_pairs, skipped = [], []
    source_by_ip = {}
    for ip, (hostname, source) in raw.items():
        name, reason = normalize_name(hostname)
        if name is None:
            skipped.append((ip, hostname, reason))
            continue
        v6_pairs.append((ip, name))
        source_by_ip[ip] = source
    decided, shared = decide_aaaa_names(a_identity["pairs"], a_identity["macs"], v6_pairs, macs6)
    name_of = dict(v6_pairs)
    skipped.extend((ip, name_of[ip], reason) for ip, _name, reason in shared)
    desired = {name: ip for ip, name in decided}
    source_by_name = {name: source_by_ip[ip] for ip, name in decided}
    return desired, source_by_name, skipped


# ── Ledger (ds_records) ─────────────────────────────────────────────────────────


def _ledger_for_target(target_id):
    """`({name: ip}, rows)` for a target's ledger, or None when it could not be read. (1.3.0) The dict is the IPv4 (A) records
    alone, as before; `rows` holds every row, each with its `family` (4 or 6), and `_ledger6_of(rows)` is the AAAA records.

    v1.1.3 - a database failure here used to propagate uncaught: the records list, the Unbound export and a
    Preview answered with a 500, and a sync died mid-plan. It is None, never `({}, [])`: an unreadable ledger is
    not an empty one, and a plan made against an empty ledger would re-add every record and forget which ones
    Jen owns. Each caller turns None into its own plain answer (`_plan_for_target` into a remote_error)."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT name, ip, source, family FROM ds_records WHERE target_id=%s", (target_id,))
            rows = cur.fetchall()
    except Exception as e:
        logger.error(f"DNS Sync: could not read the ledger of target {target_id}: {type(e).__name__}")
        return None
    finally:
        if db:
            db.close()
    return {r["name"]: r["ip"] for r in rows if _row_family(r) == 4}, rows


def _row_family(row):
    """Pure: the family of a ledger row: 6 for an AAAA record, 4 for everything else (a row from before 1.3.0 has none)."""
    return 6 if row.get("family") == 6 else 4


def _ledger6_of(rows):
    """Pure: `{name: ip}` of the AAAA records in a ledger's rows."""
    return {r["name"]: r["ip"] for r in rows if _row_family(r) == 6}


# ── Remote clients (impure: urllib only, TLS verified by default) ──────────────


def _ssl_context(url, allow_self_signed):
    if not url.startswith("https://"):
        return None
    ctx = ssl.create_default_context()
    if allow_self_signed:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NotJson:
    """(1.3.0, BU17) What `_http_call` hands back as the parsed body when the server answered with text that is not JSON (a login
    page, a proxy's error page). It is false, as `None` is, so a caller that reads `parsed or {}` is unchanged; a reader of the
    server's list tells it from a body that really was `null`."""

    def __bool__(self):
        return False

    def __repr__(self):
        return "NOT_JSON"


NOT_JSON = _NotJson()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is never followed: the request carries a credential that belongs to the configured address alone."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(req, timeout, context):
    handlers = [_NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)


def _http_call(method, url, headers=None, body=None, allow_self_signed=False):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with _open_no_redirect(req, _HTTP_TIMEOUT_S, _ssl_context(url, allow_self_signed)) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace") if e.fp else ""
        status = e.code
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise _SyncError(str(e)[:200]) from e
    if 300 <= status <= 399:
        raise _SyncError(
            f"The DNS server answered with a redirect (HTTP {status}). Jen does not follow a redirect: check the server's address."
        )
    parsed = NOT_JSON
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = NOT_JSON
    return status, parsed


def _pihole_sid(target):
    password = ""
    if target.get("credential"):
        from jen.plugin_api import decrypt_secret

        password = decrypt_secret(target["credential"])
    _status, parsed = _http_call(
        "POST",
        f"{target['url']}/api/auth",
        body={"password": password},
        allow_self_signed=bool(target.get("allow_self_signed")),
    )
    session = (parsed or {}).get("session") or {}
    if not session.get("valid"):
        raise _SyncError(session.get("message") or "Pi-hole authentication failed")
    return session.get("sid")


def _pihole_logout(target, sid):
    """Best effort: end the session this sync opened (`DELETE /api/auth`). A
    failure is only logged — the session expires by itself in 30 minutes."""
    if not sid:
        return
    try:
        _http_call(
            "DELETE",
            f"{target['url']}/api/auth",
            headers={"X-FTL-SID": sid},
            allow_self_signed=bool(target.get("allow_self_signed")),
        )
    except _SyncError as e:
        logger.debug(f"DNS Sync: Pi-hole logout failed: {e}")


@contextlib.contextmanager
def _remote_session(target):
    """One authenticated session per sync or preview: yields the Pi-hole `sid`
    (None for AdGuard Home, whose auth is per-request Basic, and for a Pi-hole
    with no password set) and logs it out on the way out. Before 1.0.2 every
    `_pihole_fetch_remote` opened its own and nothing ever closed one — Pi-hole
    caps concurrent sessions, so a busy target could lock the operator out of
    their own web interface."""
    sid = _pihole_sid(target) if target["kind"] == "pihole" else None
    try:
        yield sid
    finally:
        if target["kind"] == "pihole":
            _pihole_logout(target, sid)


def _pihole_fetch_remote(target, sid):
    headers = {"X-FTL-SID": sid} if sid else {}
    status, parsed = _http_call(
        "GET",
        f"{target['url']}/api/config/dns/hosts",
        headers=headers,
        allow_self_signed=bool(target.get("allow_self_signed")),
    )
    if status != 200:
        raise _SyncError(f"Pi-hole GET hosts failed (HTTP {status})")
    # (1.3.0, BU17) A 200 whose body is not the server's list is a failed read, never an empty server: the planner would read
    # "none" as "every record Jen wrote is gone from it" and write them all again, or as nothing to keep.
    lines = None
    if isinstance(parsed, dict):
        config = parsed.get("config")
        dns = config.get("dns") if isinstance(config, dict) else None
        lines = dns.get("hosts") if isinstance(dns, dict) else None
    # (1.3.1, CY) every entry of the list is text. A line that is text and that Jen's format does not parse is a foreign record and is left
    # alone; an entry that is no text at all is not the list of a Pi-hole.
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        raise _SyncError(_NOT_THE_LIST.format(server="Pi-hole"))
    out = set()
    for line in lines:
        parsed_line = parse_pihole_hosts_line(line)
        if parsed_line:
            ip, name = parsed_line
            out.add((name, ip))
    return out


def _pihole_apply(target, sid, method, ip, name):
    headers = {"X-FTL-SID": sid} if sid else {}
    path = pihole_hosts_value_path(ip, name)
    status, _parsed = _http_call(
        method,
        f"{target['url']}/api/config/dns/hosts/{path}",
        headers=headers,
        allow_self_signed=bool(target.get("allow_self_signed")),
    )
    ok_statuses = (201,) if method == "PUT" else (204,)
    if status not in ok_statuses and not (method == "DELETE" and status == 404):
        raise _SyncError(f"Pi-hole {method} hosts/{name} failed (HTTP {status})")


def _adguard_auth_header(target):
    credential = ""
    if target.get("credential"):
        from jen.plugin_api import decrypt_secret

        credential = decrypt_secret(target["credential"])
    import base64

    token = base64.b64encode(credential.encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


class _RemotePairs(set):
    """The `(name, ip)` pairs a server holds. `disabled` is the subset it holds SWITCHED OFF (AdGuard Home's
    `enabled: false`), which does not resolve.

    v1.1.5 (BF10) - a rewrite somebody switched off is still on the server, so the planner still leaves it alone: adding
    Jen's own record beside it would put two equal entries there, and AdGuard Home's delete removes every equal entry,
    which would take the operator's record with Jen's when the lease ends. What 1.1.4 did not do is SAY so: Preview
    listed the pair as already on the server while the name answered nothing. Preview now lists it on its own."""

    def __init__(self, pairs=()):
        super().__init__(pairs)
        self.disabled = set()


def _adguard_fetch_remote(target):
    headers = _adguard_auth_header(target)
    status, parsed = _http_call(
        "GET",
        f"{target['url']}/control/rewrite/list",
        headers=headers,
        allow_self_signed=bool(target.get("allow_self_signed")),
    )
    if status != 200:
        raise _SyncError(f"AdGuard Home GET rewrite/list failed (HTTP {status})")
    # (1.3.0, BU17) The list is a JSON list, and an AdGuard Home that holds no rewrite answers `[]` (measured on v1.0.2, 2026-12-19). Text
    # that is not JSON (a web page: an address with a wrong path or a proxy in front answers 200 with HTML), `null`, an object or anything
    # else is not its list, and is a failed read, never an empty server.
    # (1.3.1, CY) and every entry of it is a rewrite: an object with a `domain` and an `answer` that are text. A list of objects that are
    # not rewrites is not its list either, and reads as an empty server only by accident.
    if not isinstance(parsed, list) or not all(
        isinstance(entry, dict) and isinstance(entry.get("domain"), str) and isinstance(entry.get("answer"), str)
        for entry in parsed
    ):
        raise _SyncError(_NOT_THE_LIST.format(server="AdGuard Home"))
    suffix = f".{target['domain']}"
    out = _RemotePairs()
    for entry in parsed:
        domain = str(entry.get("domain", ""))
        if domain.endswith(suffix):
            pair = (domain[: -len(suffix)], canonical_ip(entry.get("answer", "")))
            out.add(pair)
            if entry.get("enabled") is False:
                out.disabled.add(pair)
    return out


def _adguard_apply(target, action, ip, name):
    headers = _adguard_auth_header(target)
    body = {"domain": adguard_fqdn(name, target["domain"]), "answer": ip}
    path = "add" if action == "add" else "delete"
    status, _parsed = _http_call(
        "POST",
        f"{target['url']}/control/rewrite/{path}",
        headers=headers,
        body=body,
        allow_self_signed=bool(target.get("allow_self_signed")),
    )
    if status != 200:
        raise _SyncError(f"AdGuard Home {action} {name} failed (HTTP {status})")


def _fetch_remote(target, sid=None):
    if target["kind"] == "pihole":
        return _pihole_fetch_remote(target, sid)
    return _adguard_fetch_remote(target)


def _apply_add(target, sid, name, ip):
    if target["kind"] == "pihole":
        _pihole_apply(target, sid, "PUT", ip, name)
    else:
        _adguard_apply(target, "add", ip, name)


def _apply_remove(target, sid, name, ip):
    if target["kind"] == "pihole":
        _pihole_apply(target, sid, "DELETE", ip, name)
    else:
        _adguard_apply(target, "remove", ip, name)


# ── Sync orchestration (impure: DB + network; the pure planner does the thinking) ──


def _plan_for_target(target, sid=None, session_error=None):
    """(plan, desired, source_by_name, ledger, skipped, remote_error).
    Fetches the remote list once, on the caller's session. A fetch failure
    still returns a plan (add-only, `remote` degrades to an empty set) so PREVIEW can show
    the operator something and say why; a real sync must not act on it —
    `_sync_one_target` aborts when `remote_error` is set."""
    try:
        a_identity = {}  # (1.3.1) what the AAAA half decides its names with
        desired, source_by_name, skipped = _desired_for_target(target, a_identity)
    except _SourceFailed as failed:
        # (1.2.0) nothing is planned from a source that could not be read; a sync stops on `remote_error`, a Preview shows it
        # (1.3.0, BU2) and the sentence names the source
        nothing = {"add": [], "update": [], "remove": [], "present": []}
        return nothing, {}, {}, {}, [], source_failed_text(str(failed))
    except _ScopeInvalid:
        logger.error(f"DNS Sync: the saved subnet selection of target {target.get('id')} could not be read")
        nothing = {"add": [], "update": [], "remove": [], "present": []}
        return nothing, {}, {}, {}, [], _SCOPE_INVALID
    ledger_read = _ledger_for_target(target["id"])
    if ledger_read is None:
        # Nothing is planned against a ledger that could not be read (see `_ledger_for_target`); a sync stops on
        # `remote_error` and a Preview shows it.
        nothing = {"add": [], "update": [], "remove": [], "present": []}
        return (
            nothing,
            desired,
            source_by_name,
            {},
            skipped,
            "The sync ledger could not be read; the details are in Jen's log.",
        )
    ledger, rows = ledger_read
    # (1.3.0) the AAAA half: planned only for a server whose switch is on (while IPv6 is on in Jen) or that still holds AAAA records
    # of Jen's to remove. A server with neither never asks Jen about IPv6 at all.
    ledger6 = _ledger6_of(rows)
    v6 = None
    if target.get("publish_ipv6") or ledger6:
        try:
            v6 = _desired6_plan_inputs(target, ledger6, a_identity)
        except _SourceFailed as failed:
            nothing = {"add": [], "update": [], "remove": [], "present": []}
            return nothing, {}, {}, {}, [], source_failed_text(str(failed))
        except _ScopeInvalid:
            logger.error(f"DNS Sync: the saved subnet selection of target {target.get('id')} could not be read")
            nothing = {"add": [], "update": [], "remove": [], "present": []}
            return nothing, {}, {}, {}, [], _SCOPE_INVALID
    remote, remote_error = set(), session_error
    if session_error is None:
        try:
            remote = _fetch_remote(target, sid)
        except _SyncError as e:
            remote_error = str(e)
    plan = plan_sync(desired, ledger, remote)
    # v1.1.5 (BF10) - for Preview only: which of the pairs left alone the server holds switched off. Nothing is applied from it.
    plan["disabled"] = sorted(pair for pair in plan["present"] if pair in getattr(remote, "disabled", ()))
    if v6 is not None:
        plan["ipv6_note"] = v6["note"]
        if v6["planned"]:
            remote6 = {pair for pair in remote if ip_family(pair[1]) == 6}
            plan6 = plan_sync(v6["desired"], ledger6, remote6)
            plan6["disabled"] = sorted(pair for pair in plan6["present"] if pair in getattr(remote, "disabled", ()))
            plan6.update(
                desired=v6["desired"], source_by_name=v6["source_by_name"], ledger=ledger6, skipped=v6["skipped"]
            )
            plan["v6"] = plan6
    return plan, desired, source_by_name, ledger, skipped, remote_error


def _desired6_plan_inputs(target, ledger6, a_identity=None):
    """(1.3.0) What the AAAA half of a plan needs: `{"planned": bool, "desired", "source_by_name", "skipped", "note"}`.

    The switch on and IPv6 on in Jen: the IPv6 sources are read and the AAAA records wanted are planned. The switch on and IPv6 off in
    Jen: nothing is read and nothing is planned, so the AAAA records Jen wrote stay as they are (and the note says so). The switch off:
    nothing is wanted, so the AAAA records Jen wrote are removed (as turning a source off removes its A records), which needs no read
    of IPv6 at all. Raises `_SourceFailed` and `_ScopeInvalid` as `_desired_for_target` does."""
    if target.get("publish_ipv6"):
        if not _ipv6_enabled():
            return {"planned": False, "desired": {}, "source_by_name": {}, "skipped": [], "note": _IPV6_OFF_NOTE}
        desired, source_by_name, skipped = _desired6_for_target(target, a_identity)
        return {"planned": True, "desired": desired, "source_by_name": source_by_name, "skipped": skipped, "note": ""}
    return {"planned": bool(ledger6), "desired": {}, "source_by_name": {}, "skipped": [], "note": ""}


# One lock per target: the debounced sync and the 15-minute reconcile both call
# `_sync_one_target`, and two runs against one target would each plan from the
# same ledger and then apply overlapping changes.
_target_locks: dict[int, threading.Lock] = {}
_target_locks_guard = threading.Lock()


def _lock_for(target_id):
    with _target_locks_guard:
        return _target_locks.setdefault(target_id, threading.Lock())


def _sync_one_target(target_id):
    lock = _lock_for(target_id)
    if not lock.acquire(blocking=False):
        logger.info(f"DNS Sync: target {target_id} is already syncing; skipping this run")
        return
    try:
        _sync_locked(target_id)
    finally:
        lock.release()


def _sync_locked(target_id):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT * FROM ds_targets WHERE id=%s", (target_id,))
            target = cur.fetchone()
    finally:
        if db:
            db.close()
    if not target or not target["enabled"] or not target["previewed_at"]:
        return

    try:
        with _remote_session(target) as sid:
            plan, _desired, source_by_name, ledger, _skipped, remote_error = _plan_for_target(target, sid)
            if remote_error:
                # The remote list is what tells a drifted record from a missing one; without it
                # every record would still cost its own 10 s call. Stop and say so.
                _record_sync_result(target_id, remote_error)
                _maybe_alert(target, remote_error)
                return
            upserts, removes, errors = apply_plan(
                plan,
                ledger,
                source_by_name,
                lambda name, ip: _apply_add(target, sid, name, ip),
                lambda name, ip: _apply_remove(target, sid, name, ip),
            )
            upserts6, removes6 = [], []
            if plan.get("v6"):
                plan6 = plan["v6"]
                upserts6, removes6, errors6 = apply_plan(
                    plan6,
                    plan6["ledger"],
                    plan6["source_by_name"],
                    lambda name, ip: _apply_add(target, sid, name, ip),
                    lambda name, ip: _apply_remove(target, sid, name, ip),
                )
                errors = errors + errors6
    except _SyncError as e:
        _record_sync_result(target_id, str(e))
        _maybe_alert(target, str(e))
        return

    try:
        _update_ledger(target_id, upserts, removes, upserts6, removes6)
    except _LedgerWriteFailed:
        # (1.3.0) the records are on the server and the ledger does not say so: a failed sync, with its sentence
        _record_sync_result(target_id, "; ".join([_LEDGER_WRITE_FAILED, *errors[:4]]))
        _maybe_alert(target, _LEDGER_WRITE_FAILED)
        return

    _record_sync_result(target_id, "; ".join(errors[:5]))
    if errors:
        _maybe_alert(target, "; ".join(errors[:3]))


def _update_ledger(target_id, applied_upsert, applied_remove, applied_upsert6=(), applied_remove6=()):
    """`applied_upsert`: [(name, ip, source)] that the remote call
    genuinely succeeded for; `applied_remove`: [name] likewise. Only
    ever reflects what was actually delivered — a failed API call
    leaves the ledger untouched so the next sync retries it.
    (1.3.0) The `...6` lists are the same for the AAAA records, written in the
    same transaction. A write that fails raises `_LedgerWriteFailed` (it used to
    be logged and swallowed): the caller turns it into a failed sync."""
    if not (applied_upsert or applied_remove or applied_upsert6 or applied_remove6):
        return
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            # removals first: an UPDATE is a removal of the old record followed by an add of the
            # new one, so the same name is in both lists and the row must end up holding the new IP
            for family, removed, upserted in (
                (4, applied_remove, applied_upsert),
                (6, applied_remove6, applied_upsert6),
            ):
                for name in removed:
                    cur.execute(
                        "DELETE FROM ds_records WHERE target_id=%s AND name=%s AND family=%s", (target_id, name, family)
                    )
                for name, ip, source in upserted:
                    cur.execute(
                        "INSERT INTO ds_records (target_id, name, ip, source, family) VALUES (%s, %s, %s, %s, %s) "
                        "ON DUPLICATE KEY UPDATE ip=VALUES(ip), source=VALUES(source)",
                        (target_id, name, ip, source, family),
                    )
        db.commit()
    except Exception as e:
        logger.error(f"DNS Sync: ledger update failed: {type(e).__name__}: {e}")
        raise _LedgerWriteFailed from e
    finally:
        if db:
            db.close()


def _record_sync_result(target_id, error_summary):
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "UPDATE ds_targets SET last_sync_at=UTC_TIMESTAMP(), last_error=%s WHERE id=%s",
                (error_summary[:300], target_id),
            )
        db.commit()
    except Exception as e:
        logger.error(f"DNS Sync: recording sync result failed: {e}")
    finally:
        if db:
            db.close()


def _maybe_alert(target, error_summary):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    last = target.get("last_alert_at")
    if last is not None and (now - last).total_seconds() < _ALERT_COOLDOWN_S:
        return
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("UPDATE ds_targets SET last_alert_at=UTC_TIMESTAMP() WHERE id=%s", (target["id"],))
        db.commit()
    except Exception as e:
        logger.error(f"DNS Sync: could not stamp last_alert_at: {e}")
    finally:
        if db:
            db.close()
    try:
        from jen.plugin_api import send_alert

        # v1.1.2 - this alert has no subnet (a target's records span every subnet it syncs) and its text carries the error summary,
        # which can name hostnames from ANY of them. Without `scoped=True` a "no subnet" alert went to every channel, a channel the
        # operator limited to some subnets included; with it, only a channel that has no subnet scope receives it.
        send_alert(
            "dns-sync_failed",
            subnet_id=None,
            scoped=True,
            name=target["name"],
            kind=target["kind"],
            error=error_summary,
        )
    except Exception as e:
        logger.warning(f"DNS Sync: could not send dns-sync_failed alert: {e}")


# ── Debounce glue (impure: threading.Timer, driven by the pure state above) ────

_debounce_lock = threading.Lock()
_debounce_timers: dict[int, threading.Timer] = {}


def _touch_target(target_id):
    with _debounce_lock:
        old = _debounce_timers.get(target_id)
        if old is not None:
            old.cancel()
        t = threading.Timer(_DEBOUNCE_DELAY_S, _fire_debounced_sync, args=(target_id,))
        t.daemon = True
        _debounce_timers[target_id] = t
        t.start()


def _fire_debounced_sync(target_id):
    with _debounce_lock:
        _debounce_timers.pop(target_id, None)
    try:
        _sync_one_target(target_id)
    except Exception as e:
        logger.error(f"DNS Sync: debounced sync of target {target_id} failed: {e}")


def _targets_touched_by_event(event):
    subnet_id = event.get("subnet_id")
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT id, subnet_ids FROM ds_targets WHERE enabled=1")
            rows = cur.fetchall()
    except Exception:
        return []
    finally:
        if db:
            db.close()
    if subnet_id is None:
        return [r["id"] for r in rows]
    out = []
    for r in rows:
        if subnet_id in _target_subnets(r):  # tolerates a list or malformed JSON; a bare json.loads did not
            out.append(r["id"])
    return out


def _on_relevant_event(event):
    for target_id in _targets_touched_by_event(event):
        _touch_target(target_id)


def _reconcile_tick():
    """The 15-minute periodic job: a full sync of every enabled,
    previewed target, independent of any event — catches anything a
    debounced event-driven sync missed (a restart mid-burst, a target
    enabled between events, drift from a manual remote edit)."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT id FROM ds_targets WHERE enabled=1 AND previewed_at IS NOT NULL")
            ids = [r["id"] for r in cur.fetchall()]
    except Exception as e:
        logger.error(f"DNS Sync: reconcile tick could not list targets: {e}")
        return
    finally:
        if db:
            db.close()
    for target_id in ids:
        try:
            _sync_one_target(target_id)
        except Exception as e:
            logger.error(f"DNS Sync: reconcile of target {target_id} failed: {e}")


# ── Investigation provider (v1.1.0, Jen 5.68.0) ──────────────────────────────

_INVESTIGATION_MAX_RECORDS = 10


def in_scope(subnet_id, accessible_subnet_ids, all_subnets):
    """Pure: may a caller with this scope see something whose subnet is `subnet_id`? An unrestricted caller may; a
    restricted one only for a subnet in its own set - and a subnet of None ("no attributable subnet") is for unrestricted
    callers only, never read as allow."""
    if all_subnets:
        return True
    return subnet_id is not None and subnet_id in set(accessible_subnet_ids or ())


def subject_names(subject):
    """Pure: the DNS labels this client is known by - its hostname, its leases' and its reservations' - normalised the way
    a sync normalises them (a name with a domain on it is cut to its first label), de-duplicated, capped."""
    raw = [getattr(subject, "hostname", "")]
    raw += [r.get("hostname") for r in (getattr(subject, "leases4", None) or []) if isinstance(r, dict)]
    raw += [r.get("hostname") for r in (getattr(subject, "reservations", None) or []) if isinstance(r, dict)]
    names = []
    for value in raw:
        name, _why = normalize_name(str(value or "").split(".")[0])
        if name and name not in names:
            names.append(name)
    return names[:6]


def subject_addresses(subject):
    """Pure: the addresses this client holds - the IPv4 one the page was opened on, its leases and its reservations; (1.3.0) and its
    IPv6 addresses (current addresses of its leases and the addresses of its reservations), in the compressed form the ledger holds.
    The subject has none of the IPv6 kind while IPv6 is off in Jen."""
    seen = []
    candidates = [getattr(subject, "ip", "")]
    candidates += [r.get("ip") for r in (getattr(subject, "leases4", None) or []) if isinstance(r, dict)]
    candidates += [r.get("ip") for r in (getattr(subject, "reservations", None) or []) if isinstance(r, dict)]
    for raw in candidates:
        try:
            addr = str(ipaddress.IPv4Address(str(raw).strip()))
        except ValueError:
            continue
        if addr not in seen:
            seen.append(addr)
    seen = seen[:6]
    candidates6 = [
        r.get("address")
        for r in (getattr(subject, "leases6", None) or [])
        if isinstance(r, dict) and r.get("type_name") == "IA_NA"
    ]
    for host in getattr(subject, "reservations6", None) or []:
        if isinstance(host, dict):
            candidates6 += [r.get("address") for r in (host.get("reservations") or []) if isinstance(r, dict)]
    seen6 = []
    for raw in candidates6:
        try:
            addr = ipaddress.IPv6Address(str(raw).strip()).compressed
        except ValueError:
            continue
        if addr not in seen6:
            seen6.append(addr)
    return seen + seen6[:6]


def investigation_card(records, names, addresses):
    """Pure: the Investigation page's card from the ledger records Jen pushed that carry this client's name or address, or
    None when there are none. A record whose name is the client's but whose address is not one it holds, or whose address is
    the client's but whose name is not one it has, does not match - DNS answers something the lease or reservation does not -
    and makes it a warn card."""
    if not records:
        return None
    rows, bad = [], 0
    for r in records[:_INVESTIGATION_MAX_RECORDS]:
        name_ok = r["name"] in names
        addr_ok = r["ip"] in addresses
        matches = name_ok and addr_ok
        if not matches:
            bad += 1
        fqdn = f"{r['name']}.{r['domain']}" if r.get("domain") else r["name"]
        verdict = (
            "matches the lease or reservation"
            if matches
            else ("its address is not one this client holds" if name_ok else "its name is not one this client has")
        )
        rows.append({"label": r.get("target_name") or "DNS server", "value": f"{fqdn} -> {r['ip']} ({verdict})"})
    targets = sorted({r.get("target_name") or "a DNS server" for r in records[:_INVESTIGATION_MAX_RECORDS]})
    where = ", ".join(targets)
    if bad:
        summary = (
            f"{bad} of {len(rows)} record{'s' if len(rows) != 1 else ''} on {where} do not match what this client holds"
        )
    else:
        summary = f"{len(rows)} record{'s' if len(rows) != 1 else ''} on {where}, all matching what this client holds"
    return {"summary": summary, "status": "warn" if bad else "ok", "rows": rows}


def _records_for_client(names, addresses):
    identity, params = [], []
    if names:
        identity.append(f"r.name IN ({in_placeholders(names)})")
        params.extend(names)
    if addresses:
        identity.append(f"r.ip IN ({in_placeholders(addresses)})")
        params.extend(addresses)
    if not identity:
        return []
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                f"SELECT r.name, r.ip, t.name AS target_name, t.domain, t.subnet_ids FROM ds_records r "  # nosec B608 - the IN lists are %s placeholders sized to the values; every value is bound below
                f"JOIN ds_targets t ON t.id = r.target_id WHERE {' OR '.join(identity)} "
                f"ORDER BY t.name, r.name LIMIT 100",
                tuple(params),
            )
            return list(cur.fetchall())
    finally:
        if db:
            db.close()


def _investigate(subject, accessible_subnet_ids, all_subnets):
    """The Investigation page's card for the client Jen resolved: the records DNS Sync pushed under its hostname or onto its
    addresses. A target is seen only by a caller who may see one of its subnets, and a record only by one who may see the
    subnet its address lives in (an address in no Kea subnet is for unrestricted callers only) - both judged against the
    scope Jen handed over, in the plugin's own filter, never taken on trust."""
    names, addresses = subject_names(subject), subject_addresses(subject)

    def can(subnet_id):
        return in_scope(subnet_id, accessible_subnet_ids, all_subnets)

    candidates = _records_for_client(names, addresses)
    if not candidates:
        return None
    subnet_map = _subnet_map()
    subnet6_map = _subnet6_map() if any(":" in r["ip"] for r in candidates) else None
    records = [
        r
        for r in candidates
        if target_visible(_target_subnets(r), can) and can(_derive_subnet_id(r["ip"], subnet_map, subnet6_map))
    ]
    card = investigation_card(records, names, addresses)
    if card is not None:
        card["href"] = "/network/dns-sync"
    return card


# ── Routes: page ────────────────────────────────────────────────────────────


def _target_rows():
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "SELECT id, name, kind, url, domain, sources, subnet_ids, allow_self_signed, enabled, "
                "previewed_at, last_sync_at, last_error, created_by, publish_ipv6 FROM ds_targets ORDER BY name"
            )
            rows = cur.fetchall()
    except Exception as e:
        logger.error(f"DNS Sync: index error: {e}")
        rows = []
    finally:
        if db:
            db.close()
    return rows


def _load_target(target_id):
    """The whole ds_targets row, or None.

    v1.1.3 - a database failure is None too (logged by class name), the same answer a missing target gets, so
    toggle, delete, preview, the records list and the export answer with their own "not found" instead of a 500."""
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("SELECT * FROM ds_targets WHERE id=%s", (target_id,))
            return cur.fetchone()
    except Exception as e:
        logger.error(f"DNS Sync: could not load target {target_id}: {type(e).__name__}")
        return None
    finally:
        if db:
            db.close()


def _visible_records(target_id):
    """The ledger rows of a target that the session user may see, or None when the ledger could not be read.
    A record's subnet is where its IP actually lives; one that lives in no known subnet belongs to
    unrestricted users only."""
    subnet_map = _subnet_map()
    ledger_read = _ledger_for_target(target_id)
    if ledger_read is None:
        return None
    _ledger, rows = ledger_read
    subnet6_map = _subnet6_map() if any(_row_family(r) == 6 for r in rows) else None
    return [r for r in rows if _can(_derive_subnet_id(r["ip"], subnet_map, subnet6_map))]


def _visible_record_counts(target_ids, subnet_map):
    """{target_id: count of ledger rows the session user may see}, for every id in `target_ids`, in
    ONE query. The index page used to call `_visible_records` (its own full `_ledger_for_target`
    query) once per row just to get its length; a page with many targets ran one query per target."""
    target_ids = list(target_ids)
    counts = dict.fromkeys(target_ids, 0)
    if not target_ids:
        return counts
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                f"SELECT target_id, ip FROM ds_records WHERE target_id IN ({in_placeholders(target_ids)})",  # nosec B608 - only `%s` placeholders are interpolated; every value is bound
                tuple(target_ids),
            )
            fetched = cur.fetchall()
            subnet6_map = _subnet6_map() if any(":" in row["ip"] for row in fetched) else None
            for row in fetched:
                if _can(_derive_subnet_id(row["ip"], subnet_map, subnet6_map)):
                    counts[row["target_id"]] = counts.get(row["target_id"], 0) + 1
    except Exception as e:
        logger.error(f"DNS Sync: record count read failed: {e}")
    finally:
        if db:
            db.close()
    return counts


def _reachable_target(target_id):
    """The target when the caller may see it at all, else None — the same answer for a
    target that does not exist and one in subnets the caller has no access to."""
    target = _load_target(target_id)
    if target is None or not target_visible(_target_subnets(target), _can):
        return None
    return target


@bp.route("/")
@login_required
def index():
    subnet_map = _subnet_map()
    visible = []
    for r in _target_rows():
        ids = _target_subnets(r)
        if not target_visible(ids, _can):
            continue
        r["can_manage"] = target_manageable(ids, _can)
        r["url"] = display_url(r.get("url"))  # a URL saved before 1.1.3 may carry user:pass@ - never printed
        visible.append(r)
    counts = _visible_record_counts([r["id"] for r in visible], subnet_map)
    rows = []
    for r in visible:
        r["record_count"] = counts.get(r["id"], 0)
        rows.append(r)
    accessible = _accessible_subnets()
    accessible_subnets = [
        {"id": sid, "name": subnet_map.get(sid, {}).get("name") or f"subnet {sid}"} for sid in sorted(accessible)
    ]
    admin = is_admin_or_above()
    return render_template(
        "dns_sync/index.html",
        rows=rows,
        kinds=_KINDS,
        sources=_SOURCES,
        accessible_subnets=accessible_subnets,
        is_admin=admin,
        can_create=admin and _all_subnets_user(),
        ipv6_on=_ipv6_is_on(),
        ipv6_off_note=_IPV6_OFF_NOTE,
    )


@bp.route("/targets/add", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "dns_sync.index")
def add_target():
    if not _all_subnets_user():
        # A target holds the DNS server's credential and applies to a whole set of subnets, so it is
        # global integration configuration: only an account that can see every subnet may create one.
        flash("Adding a DNS server needs an account that can see every subnet.", "error")
        return redirect(url_for("dns_sync.index"))

    name = request.form.get("name", "").strip()[:100]
    kind = request.form.get("kind", "")
    if kind not in _KINDS:
        flash("Pick a supported DNS server type.", "error")
        return redirect(url_for("dns_sync.index"))
    url = request.form.get("url", "").strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        flash("URL must start with http:// or https://.", "error")
        return redirect(url_for("dns_sync.index"))
    if url_has_userinfo(url):
        # Refused, not stripped: silently dropping it would save a target that cannot log in, and echoing it
        # (the URL, the password) back would repeat the very secret the field is not for.
        flash("The URL cannot contain a username or password; enter the credential in the password field.", "error")
        return redirect(url_for("dns_sync.index"))
    domain, domain_error = normalize_domain(request.form.get("domain", "lan"))
    if domain is None:
        flash(domain_error, "error")
        return redirect(url_for("dns_sync.index"))
    selected_sources = set(request.form.getlist("sources")) & set(_SOURCES)
    if not selected_sources:
        flash("Pick at least one source.", "error")
        return redirect(url_for("dns_sync.index"))
    allow_self_signed = 1 if request.form.get("allow_self_signed") else 0
    # (1.3.0) the AAAA switch is on only if IPv6 is on in Jen: a form posted while it is off cannot turn it on
    publish_ipv6 = 1 if request.form.get("publish_ipv6") and _ipv6_is_on() else 0
    credential_raw = request.form.get("credential", "")

    accessible = list(_accessible_subnets())
    scope_all = request.form.get("scope_all") == "on"
    if scope_all:
        subnet_ids = resolve_subnet_ids(None, accessible)
    else:
        try:
            selected_ids = [int(v) for v in request.form.getlist("subnet_ids")]
        except ValueError:
            selected_ids = []
        subnet_ids = resolve_subnet_ids(selected_ids, accessible)

    credential = ""
    if credential_raw:
        from jen.plugin_api import encrypt_secret

        credential = encrypt_secret(credential_raw)

    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute(
                "INSERT INTO ds_targets (name, kind, url, credential, domain, sources, subnet_ids, "
                "allow_self_signed, publish_ipv6, enabled, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 0, %s)",
                (
                    name,
                    kind,
                    url,
                    credential,
                    domain,
                    ",".join(sorted(selected_sources)),
                    json.dumps(subnet_ids),
                    allow_self_signed,
                    publish_ipv6,
                    current_user.username,
                ),
            )
        db.commit()
        flash(f"{name} added — run Preview before enabling it.", "success")
        _audit("DNSSYNC_ADD_TARGET", name, f"kind={kind} url={url}")
    except Exception as e:
        logger.error(f"DNS Sync: could not add target: {e}")
        flash("Could not add the DNS server; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("dns_sync.index"))


@bp.route("/targets/<int:target_id>/preview", methods=["POST"])
@login_required
def preview_target(target_id):
    if not is_admin_or_above():
        # A JSON answer, never a flash: the page's script reads this response, and a flash queued on it would
        # show up on whatever page the person opens next. (`require_write` flashes for a non-JSON request.)
        return jsonify({"ok": False, "error": _VIEWER_MESSAGE}), 403
    target = _reachable_target(target_id)
    if not target:
        return jsonify({"error": "not found"}), 404
    if not target_manageable(_target_subnets(target), _can):
        # Preview stamps `previewed_at`, which is what lets the target be enabled, so it is a write:
        # it needs the same every-subnet access enabling does.
        return jsonify({"error": "this DNS server covers subnets you cannot access"}), 403

    try:
        with _remote_session(target) as sid:
            plan, _desired, _source_by_name, ledger, skipped, remote_error = _plan_for_target(target, sid)
    except _SyncError as e:
        plan, _desired, _source_by_name, ledger, skipped, remote_error = _plan_for_target(
            target, None, session_error=str(e)
        )

    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("UPDATE ds_targets SET previewed_at=UTC_TIMESTAMP() WHERE id=%s", (target_id,))
        db.commit()
    except Exception as e:
        logger.error(f"DNS Sync: could not stamp previewed_at: {e}")
    finally:
        if db:
            db.close()

    disabled = plan.get("disabled", [])
    answer = {
        "add": plan["add"],
        "update": plan["update"],
        "remove": plan["remove"],
        # v1.1.5 (BF5) - each removal with the address of the record that goes: Jen's OWN record, from its ledger. Beside
        # "already on the server, left alone: nas -> 10.0.0.6" a bare "Remove: nas" read as the removal of that record.
        "removals": [[name, ledger.get(name) or ""] for name in plan["remove"]],
        "present": [pair for pair in plan["present"] if pair not in disabled],
        "disabled": disabled,
        "skipped": [{"ip": ip, "raw": raw, "reason": reason} for ip, raw, reason in skipped],
        "remote_error": remote_error,
    }
    # (1.3.0) the AAAA half, in keys of its own and only for a server that has one (the answer of any other is the 1.2.1 one)
    if plan.get("ipv6_note"):
        answer["ipv6_note"] = plan["ipv6_note"]
    plan6 = plan.get("v6")
    if plan6:
        disabled6 = plan6.get("disabled", [])
        answer.update(
            {
                "add6": plan6["add"],
                "update6": plan6["update"],
                "remove6": plan6["remove"],
                "removals6": [[name, plan6["ledger"].get(name) or ""] for name in plan6["remove"]],
                "present6": [pair for pair in plan6["present"] if pair not in disabled6],
                "disabled6": disabled6,
                "skipped6": [{"ip": ip, "raw": raw, "reason": reason} for ip, raw, reason in plan6["skipped"]],
            }
        )
    return jsonify(answer)


@bp.route("/targets/<int:target_id>/toggle", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "dns_sync.index")
def toggle_target(target_id):
    row = _reachable_target(target_id)
    if row is None:
        flash("DNS server not found.", "error")
        return redirect(url_for("dns_sync.index"))
    if not target_manageable(_target_subnets(row), _can):
        flash("That DNS server covers subnets you cannot access, so you cannot change it.", "error")
        return redirect(url_for("dns_sync.index"))
    if not row["enabled"] and not row["previewed_at"]:
        flash("Run Preview before enabling a DNS server for the first time.", "error")
        return redirect(url_for("dns_sync.index"))
    new_enabled = 0 if row["enabled"] else 1
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("UPDATE ds_targets SET enabled=%s WHERE id=%s", (new_enabled, target_id))
        db.commit()
        flash("DNS server enabled." if new_enabled else "DNS server paused.", "success")
        if new_enabled:
            _touch_target(target_id)
    except Exception as e:
        logger.error(f"DNS Sync: could not update target: {e}")
        flash("Could not update the DNS server; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("dns_sync.index"))


@bp.route("/targets/<int:target_id>/ipv6", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "dns_sync.index")
def toggle_ipv6(target_id):
    """(1.3.0) Turn "Publish IPv6 (AAAA) records" on or off for one DNS server. Judged exactly as the enable switch is (the server must
    be one the caller may see and manage). On needs IPv6 on in Jen. Turning it on clears the preview: the next sync would write
    records the operator has not seen, so the server is previewed again before it syncs. Off needs nothing: the AAAA records Jen wrote
    are removed at the next sync. (1.3.1) The form says which state it wants (`publish_ipv6` 1 or 0)."""
    row = _reachable_target(target_id)
    if row is None:
        flash("DNS server not found.", "error")
        return redirect(url_for("dns_sync.index"))
    if not target_manageable(_target_subnets(row), _can):
        flash("That DNS server covers subnets you cannot access, so you cannot change it.", "error")
        return redirect(url_for("dns_sync.index"))
    # (1.3.1) the form posts the state its button was drawn to produce. A click from a page that is stale, or a post with no field, changes
    # nothing: what the click meant is already so, or is not known, and a toggle that flipped the row as it is now would undo it.
    wanted = request.form.get("publish_ipv6")
    current = 1 if row.get("publish_ipv6") else 0
    if wanted not in ("0", "1") or int(wanted) == current:
        flash(
            "AAAA records are already " + ("on" if current else "off") + " for this DNS server; nothing was changed.",
            "info",
        )
        return redirect(url_for("dns_sync.index"))
    turning_on = wanted == "1"
    if turning_on and not _ipv6_is_on():
        flash("IPv6 is off in Jen, so AAAA records cannot be turned on.", "error")
        return redirect(url_for("dns_sync.index"))
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            if turning_on:
                cur.execute("UPDATE ds_targets SET publish_ipv6=1, previewed_at=NULL WHERE id=%s", (target_id,))
            else:
                cur.execute("UPDATE ds_targets SET publish_ipv6=0 WHERE id=%s", (target_id,))
        db.commit()
        if turning_on:
            flash("AAAA records are on for this DNS server. Run Preview before it syncs again.", "success")
        else:
            flash(
                "AAAA records are off for this DNS server. The ones Jen wrote are removed at the next sync.", "success"
            )
            if row["enabled"] and row["previewed_at"]:
                _touch_target(target_id)
        _audit("DNSSYNC_IPV6", row["name"], f"publish_ipv6={1 if turning_on else 0}")
    except Exception as e:
        logger.error(f"DNS Sync: could not update target: {e}")
        flash("Could not update the DNS server; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("dns_sync.index"))


@bp.route("/targets/<int:target_id>/delete", methods=["POST"])
@login_required
@require_write(_VIEWER_MESSAGE, "dns_sync.index")
def delete_target(target_id):
    if not _all_subnets_user():
        flash("Removing a DNS server needs an account that can see every subnet.", "error")
        return redirect(url_for("dns_sync.index"))
    if _load_target(target_id) is None:
        flash("DNS server not found.", "error")
        return redirect(url_for("dns_sync.index"))
    db = None
    try:
        db = _get_db()
        with db.cursor() as cur:
            cur.execute("DELETE FROM ds_records WHERE target_id=%s", (target_id,))
            cur.execute("DELETE FROM ds_targets WHERE id=%s", (target_id,))
        db.commit()
        flash("DNS server removed. Jen does not delete its records from the remote server automatically.", "success")
        _audit("DNSSYNC_DELETE_TARGET", str(target_id), "DNS server removed")
    except Exception as e:
        logger.error(f"DNS Sync: could not remove target: {e}")
        flash("Could not remove the DNS server; the details are in Jen's log.", "error")
    finally:
        if db:
            db.close()
    return redirect(url_for("dns_sync.index"))


@bp.route("/targets/<int:target_id>/records")
@login_required
def target_records(target_id):
    if _reachable_target(target_id) is None:
        return jsonify({"error": "not found"}), 404
    visible = _visible_records(target_id)
    if visible is None:
        return jsonify({"error": "the records could not be read"}), 503
    rows = [{"name": r["name"], "ip": r["ip"], "source": r["source"]} for r in visible]
    for row, r in zip(rows, visible, strict=True):
        if _row_family(r) == 6:
            row["type"] = "AAAA"  # (1.3.0) an A record has no `type` key, as in 1.2.1
    return jsonify({"rows": rows})


@bp.route("/targets/<int:target_id>/export-unbound")
@login_required
def export_unbound(target_id):
    target = _reachable_target(target_id)
    if target is None:
        return Response("DNS server not found.", status=404, mimetype="text/plain")
    # The same per-record filter the record list applies: an export of the whole ledger would hand
    # a subnet-restricted user the names and addresses of hosts in subnets they cannot see.
    visible = _visible_records(target_id)
    if visible is None:
        return Response("The records could not be read.", status=503, mimetype="text/plain")
    records = {r["name"]: r["ip"] for r in visible if _row_family(r) == 4}
    records6 = {r["name"]: r["ip"] for r in visible if _row_family(r) == 6}
    body = unbound_export(records, target["domain"], records6)
    return Response(
        body,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment; filename=dns-sync-{target_id}-unbound.conf"},
    )


def register(app):
    app.register_blueprint(bp)

    from jen.plugin_api import register_alert_type, register_investigation_provider, register_periodic, subscribe

    register_alert_type(
        PLUGIN_ID,
        "dns-sync_failed",
        label="DNS Sync: sync failed",
        icon="triangle-alert",
        default_template="⚠️ DNS Sync: the sync to DNS server <b>{name}</b> ({kind}) failed: {error}",
    )

    for kind in _EVENT_KINDS:
        subscribe(kind, _on_relevant_event)

    register_periodic(PLUGIN_ID, "reconcile", _reconcile_tick, 15)
    register_investigation_provider(PLUGIN_ID, title="Local DNS Sync", fn=_investigate)

    logger.info("Local DNS Sync plugin registered")
