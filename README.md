# Local DNS Sync — Jen Plugin

Pushes DHCP names — from active leases, Kea reservations, and [IPAM Lite](https://github.com/ltkojak/jen-plugin-ipam) entries — into [Pi-hole](https://pi-hole.net/) or [AdGuard Home](https://adguard.com/adguard-home/overview.html)'s local DNS, so a name like `nas.lan` resolves on the LAN without Kea DDNS, which assumes a BIND-style server most homelabs don't run.

> **IPv4 records, and IPv6 records on request.** DNS Sync writes A records. With Jen 7.4.0, a DNS server can also get AAAA records for the IPv6 addresses of its clients: turn on "Publish IPv6 (AAAA) records" for it (see below). It is off for every DNS server until you turn it on.

## Requirements

- [Jen](https://github.com/ltkojak/jen-kea) v7.4.0 or later
- A Pi-hole v6 install (the REST API introduced with `pihole-FTL` v6) or an AdGuard Home install with its `/control` API reachable from the Jen host

## Why a ledger, not a mirror

DNS Sync never treats the remote server's whole record set as something it owns. Every record it creates is written to its own ledger table, and every sync — the debounced event-driven one and the 15-minute reconcile — only ever proposes removing a name that's *in that ledger*. A record you (or anything else) added to Pi-hole or AdGuard by hand is never touched, even if DNS Sync's desired set changes underneath it and even though the remote server's own record list is fetched and compared on every sync (to catch drift, not to decide what's safe to delete). The same holds for an add: when the name and address Jen wants are already on the server and are not in the ledger, that record is yours. Jen leaves it alone, does not put it in the ledger, and Preview lists it under **Already on the server, left alone**.

The other side of that rule (since 1.1.4): a record Jen made whose ledger row has been lost is no longer Jen's, and Jen never removes it. That can happen when Jen's database is restored from an older backup (every record made since that backup is then outside the ledger) or when a ledger write failed after the record was delivered. Such a record stays on the server after its lease moves or ends, still answering with the old address, until you remove it there. Preview lists it under *Already on the server, left alone* while the name is still wanted; after a restore of Jen's database, compare that list with the server and remove what is stale.

## Who can do what

A DNS server you add to DNS Sync is an **all-known object**: Jen holds its credential and pushes to it the names of every subnet it lists. Acting on it (Preview, Enable, Pause) needs access to *every* one of those subnets; adding and removing a DNS server is for accounts that can see every subnet; a DNS server that lists no subnet is for those accounts alone. Only *seeing* is scoped: one accessible subnet is enough to see that a DNS server is listed, and its record list and Unbound export are filtered record by record by where each address lives. A DNS server you cannot see is answered like one that does not exist. Viewers can look but never change anything.

What DNS Sync writes records to is called a *DNS server* on the page and in this file since 1.1.6. Earlier versions said *target*, and the route paths (`/network/dns-sync/targets/...`), the `ds_targets` table, the audit actions `DNSSYNC_ADD_TARGET` and `DNSSYNC_DELETE_TARGET` and the lines in Jen's log still do.

## IPv6 (AAAA) records

Each DNS server has a switch, **Publish IPv6 (AAAA) records**. It is shown only while IPv6 is on in Jen, and it is off until you turn it on, so an update never adds a record to your DNS unasked. With it on, that DNS server gets, beside its A records:

- an AAAA record for each current IPv6 lease (an address, `IA_NA`) that has a hostname, and for the first address of each IPv6 reservation that has one. A delegated prefix (`IA_PD`) and a temporary address (`IA_TA`) never become a record, and neither does a reserved prefix. An IPv4-mapped address (`::ffff:a.b.c.d`) is left out too (since 1.3.4): it is an IPv4 address.
- the same name rules, the same sources (a server that does not use leases gets no AAAA records from leases, and IPAM Lite has none) and the same precedence between a reservation and a lease as the A records.
- the same scope. A DNS server lists IPv4 subnets; an IPv6 record is in that scope when its IPv6 subnet is paired with one of them (the pairing is set in Jen). An IPv6 subnet with no pair is in no DNS server's scope, and its records are for an account that can see every subnet only.
- one AAAA record per name. Where a client holds several IPv6 addresses under one name, its reservation's first address wins; with no reservation, the lease with the lowest address does. A name is one client's in both families, the final names (`-2`, `-3`) as well as the bare ones (1.3.1, 1.3.2). Two IPv4 clients that send one name get `-2`, `-3` for their A records, and an AAAA record takes the name of the A record of the same client, matched by hardware address (the one kea-dhcp6 captured, else the one a DUID-LL or DUID-LLT carries; a DUID-EN or DUID-UUID gives none). An AAAA address that cannot be matched keeps the bare name only when nobody else could be meant by it, and is otherwise skipped with a reason, which Preview shows, and never suffixed on its own. An AAAA literally named like another client's suffixed A name is skipped the same way. A record Jen published for an address that is skipped now is removed at the next sync.

Removal still comes only from Jen's ledger, which now keeps the family of each record. An AAAA record that Jen did not write is never changed or removed, and one that is already on the server for a name and address Jen wants is left alone and not taken into the ledger. Turning the switch off removes the AAAA records Jen wrote at the next sync, as turning a source off removes its A records. Turning it on clears the DNS server's preview: Preview it again before it syncs, so the AAAA records it would add are seen first.

While IPv6 is off in Jen, the IPv6 sources are not read and the AAAA records already written stay as they are. The DNS server's row says so. A sync stops, and removes nothing, when Kea's IPv6 leases or reservations cannot be read, exactly as for the IPv4 ones, and the row says which source it was.

On Pi-hole an AAAA record is a `dns.hosts` line with an IPv6 address (`2001:db8::10 nas`). That format is built from Pi-hole's documentation and was never run against a real Pi-hole. On AdGuard Home it is a DNS rewrite whose answer is the IPv6 address; that was measured against a real AdGuard Home v1.0.2 (two entries with one domain, the delete matching the answer as text, the list answering `[]` when it holds nothing). The Unbound export gains `IN AAAA` lines.

## Mandatory preview

A DNS server starts paused. The **Preview** button runs the full planner — normalise names, resolve collisions, diff against the ledger and the remote server — without applying anything, and shows exactly what would change. Only after a preview has run can a DNS server be enabled; the Enable action refuses otherwise. This isn't a UI nudge — it's enforced by the same route that switches the DNS server on. Until the first DNS server is added, the page shows a *Getting started* card in place of the table: add a DNS server, run Preview and enable it, and where the sync-failed alert is set (Settings - Alerts).

## Features

- **Three sources**, any combination: active DHCP leases, Kea reservations, IPAM Lite static/planned entries. When more than one source names the same IP differently, a reservation wins over a lease, which wins over an IPAM Lite entry
- **Name normalisation**: lower-cased, `_` mapped to `-`, anything that still isn't a valid single DNS label is skipped (with a reason, shown in Preview) rather than silently mangled; a name collision between two different IPs gets a deterministic `-2`, `-3`, … suffix by ascending IP order
- **Event-driven, debounced sync**: a lease or reservation change fires a sync ~10 seconds after the last related event in a burst quiets down, so a DHCP renewal storm doesn't hammer the DNS server with one HTTP call per lease
- **15-minute full reconcile** independent of events, catching anything a debounced sync missed (a restart mid-burst, a DNS server enabled between events, drift from a manual edit on the remote server)
- **Scope per DNS server**: pick specific Kea subnets or "all I can access" (resolved to an explicit list when you save, not re-derived from whoever happens to be logged in when a background sync runs)
- **TLS verified by default**, with an "allow a self-signed certificate" switch per DNS server for a Pi-hole or AdGuard install using one
- Credentials are stored encrypted and never rendered back — the form just shows a password field, blank, every time. A DNS server's URL is plain text and is printed on the page, so a URL that carries `user:pass@` is refused on save (the credential goes in the password field, AdGuard Home as `user:pass`); a DNS server saved by an earlier version with one in its URL is shown without it. Remove such a DNS server and add it again to clear the stored URL itself.
- **Recorded, not displayed**: `ds_targets.created_by` (the account that added a DNS server) is written for the audit trail and is not shown anywhere on the page; there is no migration to drop it.
- **On the Investigation page** (Jen 5.68.0): a card under "What else Jen knows" with the records pushed under a client's name or onto its addresses, per DNS server, and whether they match its lease or reservation
- **A server's list is read strictly** (1.3.0): a 200 answer that is not the server's list (a login page, an object, `null`) is a failed read, not an empty server. The sync stops and removes nothing, and says so on the DNS server's row. From 1.3.1 an AdGuard Home entry with no `domain` or no `answer`, or a Pi-hole host that is not text, is a failed read as well
- **Export "Unbound local-data"**: Unbound has no write API, so any DNS server's current ledger can be downloaded as a ready-to-include `local-data:` snippet instead

## Installation

Open Jen → **Settings → Plugins** and click **Install** next to Local DNS Sync. Jen downloads the release pinned in its plugin registry, verifies its checksum, and enables it; restart Jen when prompted.

To install by hand instead (a checkout without registry access), unzip `plugin.zip` from the release tag you want into `/var/lib/jen/plugins/dns-sync/`, then enable it from Settings → Plugins and restart Jen.

## Development

`python3 tools/verify.py --build` rebuilds `plugin.zip` deterministically from the tree and runs the same checks CI runs on every push and tag: the zip matches the tree byte-for-byte, no template carries an inline event handler, an inline `style=` attribute, an un-nonce'd `<script>`, or a POST form missing `csrf_token` (Jen's CSP and CSRF protection would silently break the first, third and fourth), `manifest.json`'s version matches the top `CHANGELOG.md` entry, and `plugin.py` compiles and passes ruff. The committed `plugin.zip` is the artifact Jen installs, so rebuild it in the same commit as any change.

`python3 tools/test_plugin.py` exercises every pure function — name normalisation, the collision-suffixing dedupe, the source-priority merge, the planner (including the foreign-record invariant), the Pi-hole hosts-line parser, the Unbound export, and the debounce state machine — plus the applier (an IP change leaves exactly one record), the Pi-hole session, the lock of each DNS server and every by-id route's authorization, against hand-built inputs and fakes, no Jen, database, or network access needed.

## API references

Every request shape this plugin sends is quoted in `plugin.py`'s own module docstring, pinned to the vendor's OpenAPI source (not a blog post) with the date it was read:

- Pi-hole v6: [`pi-hole/FTL`](https://github.com/pi-hole/FTL), `src/api/docs/content/specs/{auth,config}.yaml`
- AdGuard Home: [`AdguardTeam/AdGuardHome`](https://github.com/AdguardTeam/AdGuardHome), `openapi/openapi.yaml`

## Version History

See [CHANGELOG.md](CHANGELOG.md).

## License

GPL v3 — Copyright 2026 Matthew Thibodeau
