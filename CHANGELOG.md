# Local DNS Sync Plugin — Changelog

## [1.3.4] - 2026-12-26

`requires_jen` (7.4.0), `plugin_api` (3) and `kea_stores` are unchanged and there is no migration.

### Fixed: an IPv4-mapped IPv6 address is not published as an AAAA record

An address written as `::ffff:10.0.0.1` is the IPv4 address 10.0.0.1 in IPv6 clothes, and it is spelled differently by different releases of Python, so a record kept as text could stop matching itself after a system update. A lease or a reservation of kea-dhcp6 that holds one is now left out of the sync, the way Host Watchdog refuses such a target. No other address is affected.

### Corrected: the two plugins cannot be updated in either order

The entry for 1.3.3 said that this plugin and IPAM Lite could be updated in either order. That holds for this version with an older IPAM Lite, not the other way about: a copy of this plugin from before 1.3.3 reads IPAM Lite 1.10.0's IPv6 entries as entries of the IPv4 subnet with the same number. Update this plugin before IPAM Lite 1.10.0, or at the same time. A copy installed from Settings, Plugins that is older than the one Jen ships no longer runs in its place from Jen 7.4.0-beta.5: the newer of the two is loaded.

## [1.3.3] - 2026-12-25

The read of IPAM Lite's entries names its family. `requires_jen` (7.4.0), `plugin_api` (3) and `kea_stores` are unchanged and there is no migration.

### Fixed: an IPAM entry of an IPv6 subnet is not an IPv4 entry

From IPAM Lite 1.10.0 its table also holds entries of IPv6 subnets. An IPv6 subnet id and an IPv4 subnet id are two numberings, and this plugin reads IPAM's entries by IPv4 subnet id: with IPAM Lite 1.10.0 installed, an entry for an address in IPv6 subnet 1 would have been read as an entry of IPv4 subnet 1, and its label offered as a name for an address that is no A record. The read now asks for `family = 4`. An IPAM Lite before 1.10.0 has no such column and holds IPv4 only; there the read is the one it always was. (Corrected in 1.3.4: that does not let the two be updated in either order. Update this plugin before IPAM Lite 1.10.0 or at the same time, because an earlier copy of this plugin reads IPAM's IPv6 entries as IPv4 ones.) AAAA records still come from Kea's IPv6 leases and reservations only, as in 1.3.0; IPAM's IPv6 entries are not a source of them.

## [1.3.2] - 2026-12-21

One name is now one client in the FINAL names too, and an IPv6 lease with no captured hardware address can be matched by its DUID. 1.3.1 said "one name is one client" and made it true for the bare name only: when two IPv4 clients both sent `nasr`, the A half named them `nasr` and `nasr-2`, and an IPv6-only client whose own hostname was literally `nasr-2` matched no A record by name, kept `nasr-2`, and got an AAAA record on the name the A half had just given another client. `requires_jen` (7.4.0), `plugin_api` (3) and `kea_stores` are unchanged and there is no migration. Update Jen to 7.4.0-beta.3 or later first.

### Fixed: two clients could get one A name (found with the DO property check)

When two IPv4 clients sent one name and a third client had typed that name with the suffix, `nas`, `nas`, `nas-2`, 1.3.1 and every release before it gave `nas-2` to two addresses, and one of them silently overwrote the other's record. A suffix is now taken only when no client typed it and no address already holds it as its final name: that case is `nas`, `nas-3`, `nas-2`, and the client that typed `nas-2` keeps it. The lowest address of a name keeps the bare name, as before, and names with no such clash are the same as in every earlier release. A server that holds the old record has it updated to the client that typed the name at the next sync, and the other client gets `nas-3`; nothing Jen did not write is touched.

### Fixed: an AAAA named like a suffixed A name of another client (DO)

An AAAA address that matched no A record of its own name, and whose name is a final name the A half gave to a different client, is now skipped with the shared-name reason, which Preview shows, unless its hardware address is that client's. It is never suffixed on its own. A server that published such an AAAA record under 1.3.1 has it removed at the next sync, through the ledger like any record Jen wrote. A name no A record ends with, and a client whose AAAA and A names are the same and are not shared, are untouched. The correction to 1.3.1's sentence: one name is one client, and that holds for `nasr-2` as it does for `nasr`.

### Fixed: an IPv6 lease with no captured hardware address is matched by its DUID (DO)

1.3.1 never read a hardware address out of a DUID, so a lease on which kea-dhcp6 had captured none lost its AAAA record whenever its name was shared, where 1.3.0 had published it. A DUID-LL (type 3) or a DUID-LLT (type 1) of an Ethernet link layer carries the hardware address, and 1.3.2 uses it for the match. A DUID-EN, a DUID-UUID, another link layer and a malformed DUID give none. When the lease has a captured hardware address and the DUID's differs, the captured one wins.

A client with two network cards can use one card's address in its DUID-LL and the other's for IPv4. Where its name is shared, its AAAA is then skipped, as it is for any two hardware addresses that differ: a missing record, never another client's.

This version needs Jen 7.4.0.

## [1.3.1] - 2026-12-20

One name now belongs to one client in both address families. 1.3.0 decided a name that two clients send once for the A records and once, apart, for the AAAA records, so with "Publish IPv6 (AAAA) records" on, a name could carry one client's A record and another client's AAAA record. The AAAA switch's button no longer flips a switch from a page that is out of date, a list entry that is not a rewrite is a failed read, and a phone shows the AAAA mark. With the switch off, DNS Sync still sends a server the same requests 1.2.1 did. `requires_jen` (7.4.0), `plugin_api` (3) and `kea_stores` are unchanged and there is no migration. Update Jen to 7.4.0-beta.2 or later first: the version check cannot tell a 7.4.0-beta.1 install, which has no IPv6 reads for this plugin, from a later one.

### Fixed: a name two clients send is one client's records in both families (R4)

A DNS server that has the AAAA switch on decides each name once, for the A and the AAAA records together. An address is matched to a client by its hardware address, never by a MAC read out of a DUID: a lease or a reservation by hardware address gives one, and so does an IPv6 lease whose hardware address kea-dhcp6 captured. An AAAA record whose client is the client of an A record of that name takes that A record's name, `nas-2` as well as `nas`. An address that cannot be matched keeps the bare name only when nobody else could be meant by it: one A address at most, one AAAA address, and no two different hardware addresses known. In every other case the address is skipped with a reason, which Preview shows, and it is never suffixed on its own. The A records are decided as before, so a name is never taken from a client that had it. A client whose name is not shared is untouched.

A server that has the switch on can lose AAAA records it published under 1.3.0: one that is now skipped is removed, through the ledger like any record Jen wrote, at the next sync. A client with a shared name and no known hardware address has no AAAA record until the sharing ends; a missing record, never another client's.

### Fixed: the AAAA switch from a page that is out of date (R8)

The button's form now says which state it was drawn to produce. A click from a page that is out of date, or a post that names no state, changes nothing and says "already on" or "already off", where 1.3.0 flipped the switch as it stood and could turn off a switch someone had just turned on, removing its records.

### Fixed: a list that is not a list of rewrites is a failed read (CY)

AdGuard Home's list is read as a list of rewrites. An entry with no `domain` or no `answer`, or one that is not text, makes the read fail ("answered, but not with its list of local DNS records, so nothing was changed"), where `[{"domain": "x.lan"}]` read as an empty server and the sync wrote Jen's records again. A Pi-hole `hosts` list with an entry that is not text fails the same way. A line of text that Jen's format does not parse is still a record that is not Jen's and is left alone.

### Fixed: a phone shows that AAAA is on (DD)

On a narrow screen a DNS server's card now carries the line of its sources, "leases, reservations, AAAA", and the note that IPv6 is off in Jen, where it showed the name, "Needs preview" and the buttons only.

This version needs Jen 7.4.0.

## [1.3.0] - 2026-12-19

DNS Sync can now write AAAA records for IPv6 addresses, one switch per DNS server and off until you turn it on. It also says which source a stopped sync could not read, refuses to take a 200 answer that is not a server's list for an empty server, and reports a ledger write that failed instead of logging it. With the switch off, DNS Sync sends a server the same requests 1.2.1 did. This version needs Jen 7.4.0 (`requires_jen`), `plugin_api` (3) and `kea_stores` are unchanged, and there are five new migrations (3 to 7), each one plain statement.

### Added: AAAA records, a switch per DNS server (off)

Each DNS server has "Publish IPv6 (AAAA) records", shown only while IPv6 is on in Jen, on the add form and as a button on each row. With it on, a DNS server gets an AAAA record for each current IPv6 lease that has a hostname (an address of type `IA_NA`; a delegated prefix and a temporary address never do) and for the first address of each IPv6 reservation that has one (a reserved prefix never does), under the same name rules, the same sources and the same precedence of a reservation over a lease as its A records. The scope is the one the DNS server already has: an IPv6 record is in it when its IPv6 subnet is paired with one of the IPv4 subnets the server lists, and an IPv6 subnet with no pair is in no server's scope. Where a client holds several IPv6 addresses under one name, its reservation's first address wins, else the lease with the lowest address. A name can have one A and one AAAA record.

The ledger gains `family` (4 or 6; every row so far is 4) and its `ip` column is widened to 45 characters, and one row is kept per DNS server, name and family. Removal still comes only from the ledger, family by family: an AAAA record Jen did not write is never changed or removed, and one already on the server for a name and address Jen wants is left alone and is not taken into the ledger. Addresses are stored and compared compressed and in lower case. Turning the switch off removes the AAAA records Jen wrote at the next sync, as turning a source off removes its A records. Turning it on clears the DNS server's preview, so it is previewed again before it syncs: the Preview shows the AAAA records in sections of their own. A failed read of Kea's IPv6 leases or reservations stops the sync exactly as a failed IPv4 read does, and removes nothing.

While IPv6 is off in Jen, the IPv6 sources are not read and the AAAA records already written are left as they are; the DNS server's row says "IPv6 is off in Jen; AAAA records are left as they are." The records list shows the type of an AAAA record, a subnet-restricted account sees an AAAA record only when its IPv6 subnet is paired with a subnet it can see, the Unbound export has `IN AAAA` lines, and the Investigation card matches a client's IPv6 addresses.

On Pi-hole an AAAA record is a `dns.hosts` line with an IPv6 address; this was built from documentation and never run against a real Pi-hole. On AdGuard Home it is a rewrite with an IPv6 answer, measured against a real AdGuard Home v1.0.2.

### Fixed: a stopped sync says which source it could not read (BU2)

The sentence on a DNS server's row, and in its alert, was one text for Kea's leases, Kea's reservations and IPAM's entries. It now names the one that failed: "Jen could not read Kea's leases, so nothing was changed; the details are in Jen's log." (and Kea's reservations, IPAM's entries, Kea's IPv6 leases, Kea's IPv6 reservations).

### Fixed: a 200 that is not the server's list is a failed read (BU17)

Pi-hole and AdGuard Home were read as "no records" when they answered 200 with something that was not their list: a login page from an address with a wrong path or a proxy in front, an empty body, an object, `null`. The sync then added every record again and could not tell which ones were gone. Now the sync stops, removes and adds nothing, and the row says "answered, but not with its list of local DNS records, so nothing was changed". A real AdGuard Home with no rewrite answers `[]` (measured), and a Pi-hole with no record answers an empty list (from its documentation, never run against a real Pi-hole); those are still an empty server.

### Fixed: a ledger write that fails is a failed sync

A write to the ledger that the database refused was logged and forgotten, which left a record on the server that the ledger did not hold (and so, by the ledger rule, one Jen would never remove). It is now a failed sync with its own sentence ("The sync ledger could not be written, ..."), recorded on the row and sent as the sync-failed alert.

### Migrations

3 `ALTER TABLE ds_records ADD COLUMN family TINYINT NOT NULL DEFAULT 4`; 4 `ALTER TABLE ds_records MODIFY COLUMN ip VARCHAR(45) NOT NULL`; 5 `ALTER TABLE ds_records ADD UNIQUE KEY ux_target_name_family (target_id, name, family)`; 6 `ALTER TABLE ds_records DROP INDEX ux_target_name`; 7 `ALTER TABLE ds_targets ADD COLUMN publish_ipv6 TINYINT(1) NOT NULL DEFAULT 0`. They are in this order so that no row that was valid is refused at any point, and each is safe to run again and after an interruption between any two.

This version needs Jen 7.4.0.

## [1.2.1] - 2026-12-06

DNS Sync no longer follows a redirect from a DNS server, and a sync stops, instead of removing records, when IPAM's entries or the server's saved subnet selection could not be read. What a sync adds, updates and removes when everything reads is unchanged. `requires_jen` (7.3.0) and `plugin_api` (3) are unchanged, and there is no migration.

### Fixed: a redirect is never followed

Every call to Pi-hole or AdGuard Home carried its credential (the sign-in password, the session id or the Basic login) to whatever address a redirect named. A call now stops at the first answer: an answer that redirects is a failed call, with "The DNS server answered with a redirect (HTTP 302). Jen does not follow a redirect: check the server's address." The address the server redirected to is not requested and is not written to the message or to Jen's log. A failed call is handled as any other failed call: a failed sign-in or a failed read of the server's records ends that sync, and a failed add or removal is listed with the others.

### Fixed: a sync never plans from IPAM entries it could not read

A server that uses IPAM as a source took IPAM's entries as empty when the read failed for any reason, and the sync then removed every record DNS Sync had made from them. Only a missing IPAM Lite table (IPAM Lite is not installed) is still taken as no entries. Any other failure stops that sync before anything is planned, as a failed read of Kea's leases or reservations already did. The sentence on the server's row and in Preview now says "Jen could not read Kea's leases or reservations or IPAM's entries, so nothing was changed; the details are in Jen's log." IPAM is also no longer read at all for a server that does not use it as a source.

### Fixed: a sync never plans from a saved subnet selection it could not read

A saved subnet selection that was damaged was read as "no subnets", and a sync then removed every record of the server. The selection is now checked before a sync, a Preview or the 15-minute reconcile plans anything: it must be a list of subnet numbers (an empty list still means no subnet, and removes the records, as you chose). Otherwise nothing is changed, and the server's row, Preview and the failure alert say "This server's saved subnet selection could not be read. Open the server, choose its subnets again and save." The pages that only show a server read the selection as before.

This version needs Jen 7.3.0.

## [1.2.0] - 2026-12-05

DNS Sync now reads Kea's leases and reservations through Jen (7.3.0) and no longer from Kea's MySQL tables. What a sync adds, updates and removes is unchanged. `requires_jen` is now 7.3.0, the manifest lists `kea_stores` as `sql` and `api`, and there is no migration.

### Changed: the lease and reservation sources ask Jen, so they work wherever Kea keeps its data

The lease source and the reservation source used to query `lease4` and `hosts` in Kea's MySQL database directly, so they worked only on an install whose Kea keeps its data there. They now ask Jen for the current leases of each subnet and for Kea's reservations, and Jen answers the same whether Kea keeps them in PostgreSQL, in a lease file or in its configuration file. On a MySQL install a reservation kept in Kea's configuration file is now seen too. A name with no hostname, a reservation with no address and a reservation outside the DNS server's subnets are left out as before, and a read that fails still logs the same warning and gives no rows from that source.

### Fixed: a sync never plans from a source it could not read

When the leases or the reservations could not be read, the source was taken as empty, and a sync removes every record of its own that is no longer wanted: one failed read could remove every record DNS Sync had put on the DNS server. Reading through Jen makes a failed read more likely than it was, since Kea itself must answer. A source that cannot be read now stops that sync before anything is planned. The server's row shows "Jen could not read Kea's leases or reservations, so nothing was changed; the details are in Jen's log.", the failure alert is sent as for any failed sync, and Preview shows the same sentence. A source the server is not set to use is no longer read at all.

This version needs Jen 7.3.0.

## [1.1.6] - 2026-11-22

Words and page polish from the look over the pages of Jen 7.2.0-beta.5. What a sync adds, updates and removes is unchanged. `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged, and there is no migration.

### Changed: what DNS Sync writes records to is called a DNS server (plugin pages differ from each other, V52)

The page's button said *Add Target*, and so did Host Watchdog's, for a different thing: there a target is a host to probe, here it was the Pi-hole or AdGuard Home that records are written to. Neither page said what the word meant. On this page it is now a **DNS server** in everything you read: the header button and the dialog (*Add DNS Server*), the table's first column, the messages after an action (*DNS server enabled.*, *DNS server paused.*, *DNS server removed.*, *DNS server not found.*, *Run Preview before enabling a DNS server for the first time.*), the Preview dialog's last line, the card on the Investigation page, the detail of the audit entry for a removal, and this plugin's README.

The default text of the sync-failed alert changes with it, from *DNS Sync target **name** (kind) failed: error* to *DNS Sync: the sync to DNS server **name** (kind) failed: error*. A template you edited under Settings - Alerts is yours and stays as you wrote it.

What keeps the old word, on purpose: the route paths (`/network/dns-sync/targets/...`), the `ds_targets` table and the `target_id` column, the audit action names `DNSSYNC_ADD_TARGET` and `DNSSYNC_DELETE_TARGET`, and the lines in Jen's log, which name a DNS server by the same number its route path carries (*target 3*). A script or a search of the audit log written against an earlier version keeps working.

### Changed: a page with no DNS server yet shows the first steps (a first-run block on each empty plugin page, addition 11)

On a fresh install the page showed the headings of a table over one line, *No targets yet. Add one above.* Nothing said that a new entry starts paused and has to be previewed before it can be enabled, so the first thing a person met after adding one was the refusal of the Enable button; and nothing said where the alert for a failed sync is switched on.

Until the first DNS server exists the page now shows one card, *Getting started*, in place of the table:

1. Add a DNS server: the Pi-hole or AdGuard Home that should answer for your DHCP names. The step carries its own **Add DNS Server** button, which opens the same dialog as the one in the page header.
2. Run Preview on it, then enable it: Jen refuses to enable a DNS server that was never previewed, and from then on it syncs about 10 seconds after a lease or reservation changes and in full every 15 minutes.
3. Its alert, "DNS Sync: sync failed", is set under Settings - Alerts: tick it on a channel that is for every subnet, the only kind that gets it.

An account that may not add a DNS server (a viewer, or an admin limited to some subnets) sees the same card with a sentence in place of the button, and a viewer sees the third step without the link. The table is drawn again as soon as there is a DNS server to show.

### Fixed: the Add button stays at the right of the header on a tablet (V52)

At 768 px the page's one-sentence description filled the row and pushed the button onto a line of its own under it, at the left, while the other plugin pages kept theirs at the top right. The description now wraps before the button moves.

## [1.1.5] - 2026-11-20

Two fixes to Preview, from the executing pass on Jen 7.2.0-beta.3 (BF5, BF10). What a sync adds, updates and removes is unchanged. `requires_jen` (5.68.0) and `plugin_api` (3) are unchanged, and there is no migration.

### Fixed: Preview shows the address of each record it will remove (BF5)

Since 1.1.4 Preview has a section for records that are already on the server and are left alone. Beside *Already on the server, left alone: nas → 10.0.0.6*, the line *Remove: nas* with no address could be read as the removal of that record. It is the removal of the record Jen made earlier at the older address. Each removal now shows that address, from Jen's own ledger: *Remove: nas → 10.0.0.5*.

### Fixed: Preview says when a record on the server is switched off (BF10)

AdGuard Home lets you switch a rewrite off without deleting it. A rewrite with the wanted name and address that is switched off was listed as already on the server, and nothing told you the name did not resolve. Preview now lists such records under *On the server but switched off there, left alone*, with the sentence that these names do not resolve until the record is switched on or removed on the server.

Jen still adds nothing beside a record that is switched off. A second, equal entry would be removed together with yours when the lease ends, because AdGuard Home's delete removes every equal entry; that is the defect 1.1.4 fixed.

### Documented: a record Jen made and no longer has in its ledger stays on the server (BF2)

1.1.4 decided that a record the ledger does not hold is never removed or taken over. The notes of 1.1.4 gave one side of that, a record you made. The same rule reaches a record Jen made whose ledger row was lost: after a restore of Jen's database from an older backup, or after a ledger write that failed, the record stays on the server when its lease moves or ends, and keeps answering with the old address until you remove it there. The README now says so and says what to do after a restore. Nothing in the code changes.

## [1.1.4] - 2026-11-20

Two fixes to the planner, from the plugin audit for Jen 7.2.0 (DS-1, DS-7). `requires_jen` stays 5.68.0. No migration.

### Fixed: a record you made by hand could be deleted when Jen wanted the same one (DS-1)

DNS Sync removes only records that are in its own ledger. That held for a removal and not for an add. When the server already had a record you made yourself, say `nas.lan` at 10.0.0.5, and a lease or reservation later asked for exactly that name and address, the plan was "add". AdGuard Home accepts a duplicate and answers 200, so the name went into the ledger as if Jen had created it. When the lease ended the plan was "remove", and AdGuard Home's delete drops every entry with that domain and answer: your own record went with it. On Pi-hole the same add is refused as a duplicate, so that target reported an error on every sync and sent the failure alert every hour.

A wanted name and address that are already on the server, and that the ledger does not hold, are now left alone: not added, not put in the ledger, and so never removed by Jen. Preview lists them under **Already on the server, left alone**. When the ledger holds the name at an older address, Jen removes its own old record and leaves the one on the server alone.

This does not go back and repair a ledger that already claims such a record. If a target's ledger was built while this bug was live, a record of yours that matched may be in it; Jen will still treat that record as its own.

### Fixed: a second record for a name Jen manages caused an update on every sync (DS-7)

The server's list was read as one address per name, the last one winning. A second record for the same name, made by hand or of a different type, made Jen's own record look changed, so every sync planned an update; on Pi-hole that update was refused each time, with the error and the hourly alert. The list is now read as pairs of name and address, and Jen's record is "there" when its own pair is.

### The harness

`tools/test_plugin.py` runs the planner on both cases, runs both list readers against a stubbed HTTP call with two records for one name, and carries a control: the 1.1.3 planner, written out in the harness, adds the hand-made record and then removes it.

## [1.1.3] - 2026-10-12

Fix and tidy-up from a whole-tree review of Jen's bundled plugins. `requires_jen` stays 5.68.0 (everything this release imports from `jen.plugin_api` is in 5.68.0 and earlier).

### Fixed: a target's URL cannot carry a password

A URL of the form `http://user:pass@pi.hole` was accepted and stored as typed, so the DNS server's password sat in the plain-text URL column, was printed on the page next to the target's name, and was copied into the audit log's description of the add. The credential has its own field, which is stored encrypted and never shown. Adding a target whose URL has a username or password in it is now refused with one sentence that says where the credential goes; the sentence echoes neither the URL nor the password. A target saved by an earlier version with one in its URL is shown without it (host, port, path and query are kept). The stored value itself is only cleared by removing the target and adding it again, which this release does not do on the operator's behalf.

### Fixed: a database error while loading a target or its ledger was a 500

`_load_target` (behind toggle, delete, Preview, the record list and the Unbound export) and `_ledger_for_target` (behind Preview, the record list, the export and every sync's plan) had no `except`, so a database failure surfaced as an error page, and a failure inside a sync died mid-plan. Both now log the failure (the exception's class name only; nothing from the exception reaches a page) and answer the way the route already answers a target that is not there: a flash saying "Target not found." on the page routes, a 404 on the JSON ones. An unreadable ledger is deliberately not an empty one: it plans nothing and reports "The sync ledger could not be read; the details are in Jen's log." as the sync's error, because a plan made against an empty ledger would re-add every record and lose track of which ones Jen owns. The record list and the export answer 503 in that case rather than an empty list; the page says the records could not be loaded instead of "No records for this target yet."

### Fixed: the Preview route flashed on a role refusal

Preview is fetched by the page's script and reads a JSON answer. A viewer who reached it got a 403 and a flash message, and the flash was queued for whatever page they opened next. It now answers `{"ok": false, "error": "..."}` with the 403 and queues no flash.

### Changed: the copied write gate and placeholder helper are Jen's

The private `_is_admin`, `_require_write` and `_in_placeholders` are gone. The three write routes (add, toggle, delete) are decorated with `jen.plugin_api.require_write`, with this plugin's own sentence and a redirect to its own page, so a viewer sees exactly what they saw before; `_in_placeholders` was already a one-line call to `plugin_api.in_placeholders` and the call sites use it directly. The page's `is_admin` flag is `is_admin_or_above()`. The old `_is_admin` also swallowed an import failure and fell back to reading the account's role itself; that fallback is gone, so a failure to reach Jen's own check refuses rather than guessing. Left as they are, because Jen's API has no equivalent: `_derive_subnet_id` (a plugin-local, pure walk of the subnet map, covered by the harness) and the rest of the target-visibility helpers.

### Removed: a dead map in the debounce wiring

`_debounce_pending` was written on every touch and every fire and read by nothing; the live debounce is the per-target `threading.Timer`. The map and the two statements that fed it are removed. `debounce_schedule` and `debounce_ready` stay, as the pure model the harness pins; the module docstring now says nothing live calls them.

### Documented: a column that is written and never read

`ds_targets.created_by` (the account that added a target) is recorded for the audit trail and is not displayed anywhere on the page. It is not dropped: removing a column from a released table would be a destructive migration for no benefit. The README says so.

The harness gained checks for every item: the gate refuses a viewer on the three write routes with the plugin's sentence and a redirect, the Preview refusal is a JSON 403 with no flash, a URL with userinfo is refused without echoing it (and four URL shapes that only contain an `@` after the host are not mistaken for one), the page prints no userinfo, a failing database leaves `_load_target` and `_ledger_for_target` returning None with a class-name-only log line, an unreadable ledger plans nothing, and the record list and export answer 503.

## [1.1.2] - 2026-10-11

Fix. `requires_jen` stays 5.68.0; the `scoped` argument of `send_alert` this release uses is in Jen 5.68.0-beta.9 and later.

### Fixed: the sync-failed alert no longer goes to channels limited to some subnets

The *DNS sync failed* alert is about a whole target, not one subnet: a target syncs the records of every subnet it is set up for, so the alert
has no subnet id. Jen delivers an alert with no subnet id to every channel, a channel the operator limited to particular subnets included, and
this alert's text carries the error summary, which names the hostnames that failed from any of those subnets. A person who limited a channel
to one subnet was receiving the names of hosts in the others. The alert is now sent with `scoped=True`, which Jen reads as "about something that
cannot be placed in one subnet": only channels with no subnet scope receive it. The text, the cooldown and what the page shows are unchanged.

The harness runs the real `_maybe_alert` and requires `subnet_id=None` with `scoped=True`, the cooldown stamp still written, and nothing sent
inside the cooldown.

## [1.1.1] - 2026-10-07

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it); the constant this release uses is exported by Jen 5.68.0-beta.18 and later.

### Fixed: the leases that feed its DNS records

The lease source asked Kea for rows at `state=0` and nothing more. Kea keeps a lease row at state 0 past its expiry until reclamation removes it, so a lease that had already ended still supplied a name, and a name for an address that was no longer in use was pushed to Pi-hole or AdGuard Home (and kept there while the stale row lingered). The query now uses Jen's one definition of a current lease, `ACTIVE_LEASE4` (state 0 AND not past its expiry), exported through `jen.plugin_api`; the harness proves the query asks for it and that the plugin never spells the predicate itself.

## [1.1.0] - 2026-10-04

Requires Jen 5.68.0 (a 5.68.0 beta satisfies it): this release registers an **investigation provider**.

### Added: the DNS records that carry its name, on Jen's Investigation page

Jen's Investigation page (`/client`) now has a "What else Jen knows" section on its Overview, and this plugin
contributes one card to it: the records DNS Sync pushed under the client's hostname (its own, its leases' and its
reservations') or onto its addresses, on each target, and whether each one matches what the client holds. A record whose
name is the client's but whose address is not, or whose address is the client's but whose name is not, makes it a
"Needs a look" card, and its sentence also joins the Investigation page's one-line answer. A client with no record adds
no card.

A target is shown only to a caller who may see one of its subnets, and a record only to one who may see the subnet its
address lives in; an address in no Kea subnet is for unrestricted callers only. Both are judged in the plugin's own
filter against the scope Jen handed over. `requires_jen` moves to 5.68.0 because the hook does not exist before it.

## [1.0.4] - 2026-09-27

Jen's Q100 sweep: onto Jen 5.65.10's shared helpers, plus a query-count fix from the same audit.

### Fixed

- `_desired_for_target` (what a sync run actually pushes) and `_targets_touched_by_event` (which targets
  a lease/reservation change should debounce a sync for) each read a target's `subnet_ids` with a bare
  `json.loads`, while the helper written to tolerate an already-decoded list or malformed JSON
  (`_target_subnets`) sat unused two functions away. Both go through it now, so a stored value that isn't
  a clean JSON string array no longer raises out of either path.
- The target list ran one full ledger query per target just to show its record count. It is one query for
  every visible target's records now, counted in Python.

### Changed

- The dynamic `IN (...)` placeholder builder delegates to Jen's shared `in_placeholders()`.
- `tools/test_plugin.py` checks both tolerant reads directly and that the record count is one query.

## [1.0.3] - 2026-09-26

Requires Jen 5.65.2 or later, like 1.0.2.

### Fixed: database error text reached the page

A failed save put the database's own error message into the page, which can carry a table or column name, a user name or a host address. The details are now written to Jen's log and the page shows a generic message. Jen's test suite now scans every bundled plugin for this and fails on a new one; messages about the outside world this plugin was configured to talk to (a Pi-hole or AdGuard Home's own refusal or connection error, shown on the target) are the deliberate exception, because that text is the diagnostic an operator needs.

### Changed

- `tools/test_plugin.py` runs a failing database through the add route and requires a generic message with no exception text.

## [1.0.2] - 2026-09-25

Requires Jen 5.65.2 or later (the `can_access_subnet` helper in the plugin API).

### Fixed: an IP change left the old record answering

Changing a host's address planned an "update", and the applier handled an
update by adding the new record only. Pi-hole keeps every `"ip name"` line
it is given and AdGuard Home keeps every rewrite, so both servers ended up
with the old and the new address for the same name — and because the
ledger by then held the new address, nothing could ever clean the old one
up. An update is now what the module documentation always said it was: the
record the ledger holds is removed, then the new one is added. If the
removal fails the add is not attempted (the remote is unchanged and the
ledger still says so); if the removal worked and the add failed, the ledger
row is dropped so the next run is a plain add. A record Jen did not create is
still never touched.

### Fixed: routes authorised one thing and acted on another

A subnet-restricted user could preview, enable, pause or delete a target by
its id, and download its whole ledger as an Unbound file, whatever subnets
the target covered. Preview mattered most: it returned the names and
addresses of hosts in subnets the caller could not see, and stamped the
timestamp that lets a target be enabled. The bug shape this release names in every plugin: the route checked one thing (nothing, for a by-id
POST) and acted on another (a target that pushes subnets the caller has no
access to).

A DNS Sync target is now treated as an all-known object. Acting on it
(preview, enable, pause) needs access to **every** subnet it covers;
creating and deleting one — it holds the DNS server's credential and applies
to a set of subnets — is for accounts that can see every subnet; a target
that lists no subnet is likewise for those accounts alone. Only *seeing* a
target and its records stays scoped: one accessible subnet is enough to see
that a target exists, and the record list and the Unbound export are filtered
record by record, by where each address actually lives (an address in no known
subnet is for unrestricted accounts only). A target you cannot see is
answered exactly as one that does not exist. The page hides the buttons a
caller could not use.

### Fixed: a failed fetch of the remote list did not stop the sync

When reading the DNS server's current records failed, the sync carried on
with an empty picture and made one 10-second call per record, each of them
failing the same way. It now stops at the first failure, records the error
on the target and raises the usual alert. Preview still shows what it can
and says why the remote list was unavailable.

### Fixed: Pi-hole sessions were never closed

Every read of a Pi-hole opened a fresh session and nothing ever closed one;
Pi-hole caps concurrent sessions, so a busy target could lock the operator
out of their own web interface until the sessions timed out. A sync or a
preview now opens one session, uses it for every call and ends it with
`DELETE /api/auth`.

### Fixed: two syncs of one target could overlap

The debounced, event-driven sync and the 15-minute reconcile both plan from the
ledger, so two runs at once could apply overlapping changes. A run now takes a
per-target lock and skips itself when the target is already syncing.

### Fixed: the domain suffix was cut, not checked

The suffix was truncated to 63 characters and stored as typed, so a value like
`a..b` or one with a space went straight into every record name and AdGuard
rewrite. It must now be dot-separated DNS labels that fit the column, or the
target is not saved.

### Changed

- The CSRF token in the page's script is emitted with `|tojson`, not pasted
  between quotes.
- The page's static styling moved out of inline `style=` attributes into the
  page's own `<style>` block; `tools/verify.py` now fails a template that
  carries one.
- The three dynamic `IN (...)` builders carry a one-line `# nosec B608` saying
  why they are safe (only `%s` placeholders are interpolated).
- `tools/test_plugin.py` calls the real applier, session, lock and route
  functions against fakes: an IP change ends with exactly one record on the
  remote, a failed fetch makes no per-record call, a restricted caller is
  refused on every by-id route.

## [1.0.1] - 2026-09-24

### Fixed: the plugin could not load on any Jen install

1.0.0's own alert type was registered as `dns_sync_failed` — an
all-underscore name — but Jen requires a plugin's alert type id to
start with the plugin's own id followed by an underscore, and this
plugin's id is `dns-sync`, with a hyphen. `dns_sync_failed` doesn't
start with `dns-sync_`, so `register_alert_type` raised on every
single start, Jen's per-plugin error handling caught it and moved on,
and Local DNS Sync never loaded: no nav item, no routes, no sync,
ever, on any install. The alert type is now `dns-sync_failed`,
matching the plugin's actual id; nothing else about it changes.

`tools/test_plugin.py` now calls `register(app)` end to end against a
stub that enforces the same id-prefix rule Jen's real
`register_alert_type` does, so a mismatch like this is caught before
it ever reaches a commit.

## [1.0.0] - 2026-09-24

### First release

Kea's DDNS integration assumes a BIND-style server; most homelabs run
Pi-hole, AdGuard Home, or Unbound instead. Local DNS Sync pushes DHCP
names — from active leases, Kea reservations, and IPAM Lite entries —
into a Pi-hole or AdGuard Home target so a name like `nas.lan` resolves
on the LAN without touching Kea's own DDNS configuration at all.
Unbound has no write API, so a target-less "Export Unbound local-data"
download covers it instead.

Every record this plugin creates is tracked in its own ledger, and a
sync only ever proposes removing a name that's in that ledger — a
record you added to the DNS server by hand, or anything else did, is
never touched, no matter what the remote server's own record list
looks like when it's fetched for drift comparison. A target starts
paused and stays that way until an operator runs Preview, which shows
the exact adds, updates, and removes a real sync would make without
applying any of them; only then can it be enabled.

Sync itself is event-driven: a lease or reservation change debounces
into one sync roughly ten seconds after the last related event in a
burst, so a DHCP renewal storm doesn't turn into one HTTP call per
lease. A full reconcile runs every fifteen minutes regardless, to
catch anything a debounced sync missed. Names are normalised to valid
DNS labels (lower-cased, underscores mapped to hyphens) and a
collision between two different addresses gets a deterministic
suffix rather than overwriting either one. Credentials are stored
encrypted and are never shown again once saved.

Built on Jen 5.57.0's plugin API v3 from the first commit: sprite
icons, a phone-ready rowlist, and no inline styles.
