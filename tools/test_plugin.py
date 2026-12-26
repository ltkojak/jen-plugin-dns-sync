#!/usr/bin/env python3
"""
tools/test_plugin.py — the plugin's own unit checks, run by CI after
tools/verify.py. Loads plugin.py with importlib against a stub `jen`
package and fake Flask/flask_login modules so nothing here needs Jen, a
database, or a browser; every check exercises a PURE function of the
plugin with hand-built inputs.

Run: `python3 tools/test_plugin.py` (exit 1 on the first failing check).
"""

import functools
import importlib.util
import os
import pathlib
import sys
import types
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _stub_modules():
    """Enough of flask / flask_login for plugin.py to import."""
    flask = types.ModuleType("flask")

    class Blueprint:
        def __init__(self, *a, **k):
            pass

        def route(self, *a, **k):
            def deco(fn):
                return fn

            return deco

    flask.Blueprint = Blueprint
    flask.Response = object
    for name in ("flash", "jsonify", "make_response", "redirect", "render_template", "url_for"):
        setattr(flask, name, lambda *a, **k: None)
    flask.request = None
    sys.modules["flask"] = flask
    fl = types.ModuleType("flask_login")
    fl.current_user = types.SimpleNamespace(username="tester", all_subnets=True, role="admin")
    fl.login_required = lambda fn: fn
    sys.modules["flask_login"] = fl

    # plugin.py imports `require_write` / `is_admin_or_above` / `in_placeholders` from jen.plugin_api at the
    # top (a decorator has to exist when the route is defined), so a stub is installed before it loads. The
    # gate is Jen's real one in shape (jen/services/plugin_helpers.py::require_write): an admin passes, a
    # JSON or /api/ request gets a 403 body, anything else a flash and a redirect. What it did is recorded
    # in GATE_CALLS so a check can see that a refusal flashed (a page) or did not (JSON).
    api = types.ModuleType("jen.plugin_api")

    def is_admin_or_above():
        return fl.current_user.role in ("superadmin", "admin")

    def require_write(message="Viewers can look at this but not change it.", redirect_endpoint="dashboard.dashboard"):
        def deco(fn):
            @functools.wraps(fn)
            def wrapped(*args, **kwargs):
                if is_admin_or_above():
                    return fn(*args, **kwargs)
                req = flask.request
                if req is not None and (req.is_json or req.path.startswith("/api/")):
                    GATE_CALLS.append(("json", message))
                    return ({"error": message}, 403)
                GATE_CALLS.append(("flash", message))
                return ("gate-redirect", redirect_endpoint)

            return wrapped

        return deco

    api.is_admin_or_above = is_admin_or_above
    api.require_write = require_write
    api.in_placeholders = lambda values: ",".join(["%s"] * len(list(values))) if list(values) else "NULL"
    api.leases4_of_subnet = lambda subnet_id: []
    api.reservations4 = list
    jen_pkg = types.ModuleType("jen")
    jen_pkg.plugin_api = api
    sys.modules["jen"] = jen_pkg
    sys.modules["jen.plugin_api"] = api


def load_plugin():
    _stub_modules()
    spec = importlib.util.spec_from_file_location("dns_sync_plugin", os.path.join(ROOT, "plugin.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeApp:
    def register_blueprint(self, bp):
        pass


def _stub_jen_plugin_api():
    """A stub `jen`/`jen.plugin_api` sufficient for register(app) to run
    end to end, with register_alert_type enforcing the SAME
    '<plugin_id>_' prefix rule Jen's real one does (jen/services/alerts.py)
    — this is what actually catches a mismatched type_id locally instead
    of only in CI against a real app. Returns the list every
    register_periodic() call is recorded into."""
    periodic_calls = []

    def register_alert_type(plugin_id, type_id, **kwargs):
        prefix = f"{plugin_id}_"
        if not type_id.startswith(prefix):
            raise ValueError(f"type_id {type_id!r} must start with {prefix!r}")

    def register_periodic(plugin_id, name, fn, every_minutes):
        periodic_calls.append((plugin_id, name, fn, every_minutes))

    jen_pkg = types.ModuleType("jen")
    plugin_api = types.ModuleType("jen.plugin_api")
    plugin_api.register_alert_type = register_alert_type
    plugin_api.register_periodic = register_periodic
    plugin_api.subscribe = lambda kind, fn: None
    plugin_api.register_investigation_provider = lambda *a, **k: INVESTIGATION_CALLS.append((a, k))
    plugin_api.can_access_subnet = lambda subnet_id, *, allow_unattributed=False: True
    plugin_api.leases4_of_subnet = lambda subnet_id: []
    plugin_api.reservations4 = list
    plugin_api.in_placeholders = lambda values: ",".join(["%s"] * len(list(values))) if list(values) else "NULL"
    jen_pkg.plugin_api = plugin_api
    sys.modules["jen"] = jen_pkg
    sys.modules["jen.plugin_api"] = plugin_api
    return periodic_calls


failures = []
INVESTIGATION_CALLS = []  # every register_investigation_provider() call
GATE_CALLS = []  # what the stub require_write refused, and how: ("flash", message) or ("json", message)


def check(cond, msg):
    if cond:
        print(f"ok    {msg}")
    else:
        failures.append(msg)
        print(f"FAIL  {msg}")


class _Form(dict):
    def getlist(self, key):
        v = self.get(key)
        return [] if v is None else [v] if isinstance(v, str) else list(v)


def ipv6_checks():
    """(1.3.0) AAAA records, BU2 (which source failed), BU17 (a 200 that is not the server's list), the ledger write that is no longer swallowed."""
    from datetime import datetime as _dt

    NOTHING = {"add": [], "update": [], "remove": [], "present": []}

    # ── pure: families, the stored form, the Pi-hole line, the Unbound export ────
    p = load_plugin()
    check(p.ip_family("10.0.0.5") == 4 and p.ip_family("fd00::5") == 6, "ip_family: 4 for IPv4, 6 for IPv6")
    check(
        p.ip_family("nas.lan") is None and p.ip_family("") is None and p.ip_family("1.2.3") is None,
        "ip_family: a CNAME answer, an empty text and a short address are None",
    )
    check(
        p.canonical_ip("2001:DB8:0:0::1") == "2001:db8::1" and p.canonical_ip(" FD00:0:0:0:0:0:0:5 ") == "fd00::5",
        "canonical_ip: an IPv6 address is the compressed lower-case form, with the spaces gone",
    )
    check(
        p.canonical_ip("10.0.0.5") == "10.0.0.5" and p.canonical_ip("nas.lan") == "nas.lan",
        "canonical_ip: an IPv4 address and a name are returned as they are",
    )
    check(
        p.parse_pihole_hosts_line("FD00:0:0::5 nas") == ("fd00::5", "nas"),
        "parse_pihole_hosts_line (1.3.0): an IPv6 line is read, in the compressed form",
    )
    check(
        p.parse_pihole_hosts_line("fd00::5 nas") == ("fd00::5", "nas")
        and p.parse_pihole_hosts_line("fd00::zz nas") is None
        and p.parse_pihole_hosts_line("10.0.0.5 nas") == ("10.0.0.5", "nas"),
        "parse_pihole_hosts_line (1.3.0): a bad IPv6 address is refused, an IPv4 line is as it was",
    )
    check(
        p.pihole_hosts_value_path("fd00::5", "nas") == "fd00%3A%3A5%20nas",
        f"pihole_hosts_value_path: the colons of an IPv6 address are encoded (got {p.pihole_hosts_value_path('fd00::5', 'nas')})",
    )
    both = p.dedupe_names([("fd00::9", "nas"), ("fd00::2", "nas"), ("fd00::10", "x")])
    check(
        sorted(both) == sorted([("fd00::9", "nas-2"), ("fd00::2", "nas"), ("fd00::10", "x")]),
        f"dedupe_names (1.3.0): IPv6 addresses are ordered as numbers, the lowest keeps the bare name (got {both})",
    )
    check(
        p.unbound_export({"nas": "10.0.0.5"}, "lan") == 'local-data: "nas.lan. IN A 10.0.0.5"\n'
        and p.unbound_export({"nas": "10.0.0.5"}, "lan", {}) == p.unbound_export({"nas": "10.0.0.5"}, "lan"),
        "unbound_export: no AAAA records, the 1.2.1 file byte for byte",
    )
    check(
        p.unbound_export({"nas": "10.0.0.5", "tv": "10.0.0.6"}, "lan", {"nas": "fd00::5"})
        == 'local-data: "nas.lan. IN A 10.0.0.5"\nlocal-data: "nas.lan. IN AAAA fd00::5"\nlocal-data: "tv.lan. IN A 10.0.0.6"\n',
        "unbound_export (1.3.0): a name with both has its A line, then its AAAA line",
    )

    # ── BU2: the sentence names the source ────────────────────────────────────
    said = {k: p.source_failed_text(k) for k in ("leases", "reservations", "ipam", "leases6", "reservations6", "x")}
    check(
        said["leases"] == "Jen could not read Kea's leases, so nothing was changed; the details are in Jen's log."
        and said["reservations"].startswith("Jen could not read Kea's reservations,")
        and said["ipam"].startswith("Jen could not read IPAM's entries,")
        and said["leases6"].startswith("Jen could not read Kea's IPv6 leases,")
        and said["reservations6"].startswith("Jen could not read Kea's IPv6 reservations,"),
        f"source_failed_text (BU2): each source has its own sentence (got {said})",
    )
    check(
        "x" not in said["x"].replace("nothing was changed", "") and len(set(said.values())) == 6,
        "source_failed_text (BU2): a key that is not a source is named as one of its sources, never printed",
    )

    # ── the IPv6 subnet and its pair ──────────────────────────────────────────
    m6 = {
        1: {"name": "lan6", "cidr": "fd00:1::/64", "paired_subnet4_id": 1},
        2: {"name": "iot6", "cidr": "fd00:2::/64", "paired_subnet4_id": 2},
        3: {"name": "alone6", "cidr": "fd00:3::/64", "paired_subnet4_id": None},
        4: {"name": "wide6", "cidr": "fd00::/16", "paired_subnet4_id": 9},
    }
    m4 = {1: {"cidr": "10.0.0.0/24"}, 2: {"cidr": "10.0.1.0/24"}}
    check(
        p._derive_subnet_id("fd00:1::5", m4, m6) == 1 and p._derive_subnet_id("fd00:2::5", m4, m6) == 2,
        "_derive_subnet_id (1.3.0): an IPv6 address is the IPv4 subnet its IPv6 subnet is paired with",
    )
    check(
        p._derive_subnet_id("fd00:3::5", m4, m6) is None and p._derive_subnet_id("2001:db8::1", m4, m6) is None,
        "_derive_subnet_id (1.3.0): an unpaired IPv6 subnet and an address in none are None (unrestricted accounts only)",
    )
    check(
        p._derive_subnet_id("fd00:9::5", m4, m6) == 9,
        "_derive_subnet_id (1.3.0): the longest prefix that holds the address decides (a /16 is only the last resort)",
    )
    check(
        p._derive_subnet_id("fd00:1::5", m4) is None
        and p._derive_subnet_id("10.0.0.7", m4) == 1
        and p._derive_subnet_id("nonsense", m4, m6) is None,
        "_derive_subnet_id (1.3.0): no IPv6 map is None, an IPv4 address is as it was, text that is no address is None",
    )
    check(
        p.pair_of_subnet6(1, m6) == 1
        and p.pair_of_subnet6("2", m6) == 2
        and p.pair_of_subnet6(3, m6) is None
        and p.pair_of_subnet6(77, m6) is None
        and p.pair_of_subnet6("x", m6) is None,
        "pair_of_subnet6: the pair of a known IPv6 subnet, None for no pair, an unknown subnet and junk",
    )

    # ── the candidates of the IPv6 sources ────────────────────────────────────
    def lease(address, host, duid="AA01", subnet=1, kind="IA_NA", mac=""):
        return {
            "address": address,
            "prefix_len": 128,
            "lease_type": kind,
            "duid_hex": duid,
            "iaid": 1,
            "mac_hex": mac,
            "hostname": host,
            "subnet_id": subnet,
        }

    def reservation(addresses, host, ident="AA01", ident_type=1, subnet=1, prefixes=()):
        return {
            "addresses": tuple(addresses),
            "prefixes": tuple(prefixes),
            "hostname": host,
            "ident_hex": ident,
            "ident_type": ident_type,
            "subnet_id": subnet,
        }

    leases_in = [
        lease("fd00:1::20", "nas"),
        lease("fd00:1::10", "nas"),  # the same client holds two addresses under one name: the lowest
        lease("fd00:1::30", "pd", kind="IA_PD"),  # a delegated prefix is never a record
        lease("fd00:1::31", "temp", kind="IA_TA"),  # a temporary address neither
        lease("fd00:1::32", ""),  # no hostname
        lease("fd00:2::5", "iot", duid="BB01", subnet=2),
        lease("fd00:3::5", "unpaired", duid="CC01", subnet=3),  # its IPv6 subnet has no pair: in no scope
        lease("fd00:7::5", "unknown", duid="DD01", subnet=7),  # a subnet Jen does not know
        lease("FD00:1:0:0::40", "Upper", duid="EE01"),
    ]
    got_l, got_r = p.pick_candidates6(leases_in, [], {1}, m6)
    check(
        got_l
        == [
            {"ip": "fd00:1::10", "hostname": "nas", "subnet_id": 1},
            {"ip": "fd00:1::40", "hostname": "Upper", "subnet_id": 1},
        ]
        and got_r == [],
        f"pick_candidates6: IA_NA leases with a hostname in the scope, one per client and name, the lowest address (got {got_l})",
    )
    got_l, _r = p.pick_candidates6(leases_in, [], {1, 2}, m6)
    check(
        [e["ip"] for e in got_l] == ["fd00:1::10", "fd00:1::40", "fd00:2::5"] and got_l[-1]["subnet_id"] == 2,
        f"pick_candidates6: the scope is the PAIRED IPv4 subnets (got {got_l})",
    )
    got_l, _r = p.pick_candidates6(leases_in, [], set(), m6)
    check(got_l == [], "pick_candidates6: an empty scope wants nothing")
    # 1.3.4 (Q286 KM) - an IPv4-mapped address is no AAAA record, whichever way it is spelled (R7)
    mm = {1: {"cidr": "::ffff:0:0/96", "paired_subnet4_id": 1}}
    for text in ("::ffff:10.0.0.1", "::ffff:a00:1"):
        got_l, got_r = p.pick_candidates6(
            [lease(text, "mapped")], [reservation([text], "mapped-res", ident="DD93")], {1}, mm
        )
        check(got_l == [] and got_r == [], f"pick_candidates6 (KM): {text} is in no record (got {got_l}, {got_r})")
    res_in = [
        reservation(["fd00:1::100", "fd00:1::101"], "printer", ident="DD99"),
        reservation([], "prefix-only", ident="DD98", prefixes=["fd00:1:1::/64"]),
        reservation(["fd00:1::102"], "", ident="DD97"),
        reservation(["fd00:2::7"], "other-subnet", ident="DD96", subnet=2),
        reservation(["fd00:3::7"], "unpaired", ident="DD95", subnet=3),
        reservation(["fd00:1::103"], "global", ident="DD94", subnet=None),
    ]
    _l, got_r = p.pick_candidates6([], res_in, {1}, m6)
    check(
        got_r == [{"ip": "fd00:1::100", "hostname": "printer", "subnet_id": 1}],
        f"pick_candidates6: a reservation's FIRST address; no prefix, no hostname, no pair, no scope, no global one (got {got_r})",
    )
    linked = [reservation(["fd00:1::200"], "NAS", ident="AA01", ident_type=1)]
    got_l, got_r = p.pick_candidates6(leases_in, linked, {1}, m6)
    check(
        [e["ip"] for e in got_l] == ["fd00:1::40"] and [e["ip"] for e in got_r] == ["fd00:1::200"],
        f"pick_candidates6: the reservation of a client (its DUID) wins over that client's leases of the name (got {got_l}, {got_r})",
    )
    macs = [lease("fd00:1::60", "cam", duid="FF01", mac="AABBCCDDEEFF")]
    got_l, _r = p.pick_candidates6(
        macs, [reservation(["fd00:1::61"], "cam", ident="AABBCCDDEEFF", ident_type=0)], {1}, m6
    )
    check(got_l == [], "pick_candidates6: a reservation of a hardware address links the lease Kea captured it on")
    got_l, _r = p.pick_candidates6(
        macs, [reservation(["fd00:1::61"], "cam", ident="112233445566", ident_type=0)], {1}, m6
    )
    check(
        [e["ip"] for e in got_l] == ["fd00:1::60"],
        "pick_candidates6: a reservation of another client's hardware address does not hide this client's lease",
    )
    got_l, _r = p.pick_candidates6(
        [lease("fd00:1::70", "twin", duid="AB01"), lease("fd00:1::71", "twin", duid="AB02")], [], {1}, m6
    )
    check(
        len(got_l) == 2,
        "pick_candidates6: two clients with one name are two candidates (the name rules suffix the second)",
    )

    # pick_candidates6 reports the hardware addresses of its entries through `macs`; the entries and the return are 1.3.0's
    pm = {}
    p.pick_candidates6(
        [lease("fd00:1::60", "cam", duid="FF01", mac="AABBCCDDEEFF"), lease("fd00:1::61", "nomac", duid="FF02")],
        [
            reservation(["fd00:1::62"], "byduid", ident="AB0102", ident_type=1),
            reservation(["fd00:1::63"], "bymac", ident="112233445566", ident_type=0),
            reservation(["fd00:1::64"], "linked", ident="FF03", ident_type=1),
        ],
        {1},
        m6,
        pm,
    )
    check(
        pm == {"fd00:1::60": "AABBCCDDEEFF", "fd00:1::63": "112233445566"},
        f"pick_candidates6 (1.3.1): macs holds a captured hardware address and a reservation by hardware address, never one read from a DUID (got {pm})",
    )
    pm = {}
    p.pick_candidates6(
        [lease("fd00:1::70", "linked", duid="FF03", mac="AABBCCDDEE01")],
        [reservation(["fd00:1::71"], "linked", ident="FF03", ident_type=1)],
        {1},
        m6,
        pm,
    )
    check(
        pm == {"fd00:1::71": "AABBCCDDEE01"},
        f"pick_candidates6 (1.3.1): a reservation of a DUID takes the hardware address Kea captured on the lease it stands for (got {pm})",
    )

    # ── the plan of both families ──────────────────────────────────────────────
    reads = []
    ipv6_on = {"value": True}

    def make(ledger_rows, remote, v6_lease=None, v6_res=None):
        z = load_plugin()
        z._ledger_for_target = lambda tid: (
            {r["name"]: r["ip"] for r in ledger_rows if r.get("family", 4) == 4},
            ledger_rows,
        )
        z._fetch_remote = lambda target, sid=None: set(remote)
        z._leases4_of_subnet = lambda sid: []
        z._reservations4 = list
        z._ipv6_enabled = lambda: (reads.append("enabled?"), ipv6_on["value"])[1]
        z._subnet6_map = lambda: m6
        z._leases6 = (lambda: (reads.append("leases6"), v6_lease or [])[1]) if not callable(v6_lease) else v6_lease
        z._reservations6 = (
            (lambda: (reads.append("reservations6"), v6_res or [])[1]) if not callable(v6_res) else v6_res
        )
        return z

    target = {
        "id": 4,
        "name": "dns",
        "kind": "adguard",
        "subnet_ids": "[1]",
        "sources": "leases,reservations",
        "domain": "lan",
    }
    nothing_on_server = []
    world = [lease("fd00:1::10", "nas"), lease("fd00:1::50", "cam", duid="CA01")]
    z = make([], nothing_on_server, world, [reservation(["fd00:1::100"], "printer", ident="DD99")])
    reads.clear()
    plan, desired, _src, ledger, _sk, why = z._plan_for_target(dict(target))
    check(
        reads == [] and plan == dict(NOTHING, disabled=[]) and why is None,
        f"_plan_for_target: the switch off and no AAAA record in the ledger never asks Jen about IPv6 (got {reads}, {plan})",
    )
    reads.clear()
    plan, *_rest, why = z._plan_for_target(dict(target, publish_ipv6=1))
    p6 = plan.get("v6")
    check(
        p6 is not None
        and sorted(p6["add"]) == [("cam", "fd00:1::50"), ("nas", "fd00:1::10"), ("printer", "fd00:1::100")]
        and p6["remove"] == []
        and plan["add"] == []
        and why is None,
        f"_plan_for_target (1.3.0): the switch on adds the AAAA records, and the A plan is unchanged (got {plan})",
    )
    check(
        "enabled?" in reads and "leases6" in reads and "reservations6" in reads,
        f"_plan_for_target (1.3.0): the IPv6 sources are read when the switch is on (got {reads})",
    )
    both_world = make([], [("nas", "fd00:1::10")], world, [])
    plan, *_x = both_world._plan_for_target(dict(target, publish_ipv6=1, sources="leases"))
    check(
        plan["v6"]["add"] == [("cam", "fd00:1::50")] and plan["v6"]["present"] == [("nas", "fd00:1::10")],
        f"_plan_for_target (1.3.0): an AAAA record somebody made is present, never added (got {plan['v6']})",
    )
    # a name with an A record and an AAAA record: two ledger rows, the planner of each family sees its own
    rows = [
        {"name": "nas", "ip": "10.0.0.5", "source": "lease", "family": 4},
        {"name": "nas", "ip": "fd00:1::10", "source": "lease", "family": 6},
        {"name": "gone", "ip": "fd00:1::11", "source": "lease", "family": 6},
    ]
    z = make(
        rows, [("nas", "10.0.0.5"), ("nas", "fd00:1::10"), ("gone", "fd00:1::11"), ("foreign", "fd00:1::99")], world, []
    )
    z._leases4_of_subnet = lambda sid: [{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]
    plan, *_x = z._plan_for_target(dict(target, publish_ipv6=1, sources="leases"))
    check(
        plan["add"] == [] and plan["update"] == [] and plan["remove"] == [] and plan["present"] == [],
        f"_plan_for_target (1.3.0): an A record and an AAAA record of one name do not disturb each other (got {plan})",
    )
    check(
        plan["v6"]["remove"] == ["gone"] and plan["v6"]["add"] == [("cam", "fd00:1::50")],
        f"_plan_for_target (1.3.0): a lease gone removes only its own AAAA record, the foreign one is never in the list (got {plan['v6']})",
    )
    check(
        ("foreign", "fd00:1::99") not in [(n, ip) for n, ip in plan["v6"]["add"] + plan["v6"]["update"]]
        and "foreign" not in plan["v6"]["remove"],
        "_plan_for_target (1.3.0): THE INVARIANT for AAAA - a foreign AAAA record is never changed or removed",
    )
    # IPv6 off in Jen with the switch on: not read, not planned, the records stay, and the note says so
    ipv6_on["value"] = False
    reads.clear()
    plan, *_x, why = z._plan_for_target(dict(target, publish_ipv6=1, sources="leases"))
    check(
        reads == ["enabled?"]
        and "v6" not in plan
        and plan["ipv6_note"] == "IPv6 is off in Jen; AAAA records are left as they are."
        and why is None,
        f"_plan_for_target (1.3.0): IPv6 off in Jen with the switch on reads no IPv6 source, plans no AAAA change, and says so (got {reads}, {plan})",
    )
    # the switch off with AAAA records of Jen's: they are removed, which reads nothing of IPv6 (and works with IPv6 off in Jen)
    reads.clear()
    plan, *_x = z._plan_for_target(dict(target, publish_ipv6=0, sources="leases"))
    check(
        reads == [] and plan["v6"]["remove"] == ["nas", "gone"] and plan["v6"]["add"] == [] and "ipv6_note" in plan,
        f"_plan_for_target (1.3.0): the switch off removes the AAAA records Jen wrote and reads no IPv6 source (got {reads}, {plan.get('v6')})",
    )
    ipv6_on["value"] = True

    # each failed source stops the plan, says which, and removes nothing
    def boom(*_args):
        raise RuntimeError("kea-dhcp6 away")

    for label, v6_lease, v6_res, key in (
        ("the IPv6 leases", boom, [], "leases6"),
        ("the IPv6 reservations", [], boom, "reservations6"),
    ):
        z = make(rows, [("nas", "fd00:1::10")], v6_lease, v6_res)
        plan, desired, _s, led, _sk, why = z._plan_for_target(dict(target, publish_ipv6=1))
        check(
            plan == NOTHING and desired == {} and led == {} and why == z.source_failed_text(key),
            f"_plan_for_target (BU2, 1.3.0): {label} that could not be read plan nothing, remove nothing and name the source (got {plan}, {why!r})",
        )
    z = make(rows, [], boom, [])
    plan, *_x, why = z._plan_for_target(dict(target, publish_ipv6=0))
    check(
        plan["v6"]["remove"] == ["nas", "gone"] and why is None,
        "_plan_for_target (1.3.0): with the switch off a source that cannot be read is not asked, so it cannot stop a removal",
    )
    z = make(rows, [])
    z._leases4_of_subnet = boom
    plan, desired, _s, led, _sk, why = z._plan_for_target(dict(target, sources="leases"))
    check(
        why == z.source_failed_text("leases") and plan == NOTHING,
        f"_plan_for_target (BU2): the IPv4 lease source names itself (got {why!r})",
    )
    z = make(rows, [])
    z._reservations4 = boom
    why = z._plan_for_target(dict(target, sources="reservations"))[5]
    check(
        why == z.source_failed_text("reservations"),
        f"_plan_for_target (BU2): the IPv4 reservation source names itself (got {why!r})",
    )

    # ── the sync applies both families and writes one ledger transaction ─────────
    def run_sync(target_row, rows_, remote, world_leases, world_res, ledger_writer=None):
        z = make(rows_, remote, world_leases, world_res)
        z._leases4_of_subnet = lambda sid: []
        events = {"add": [], "remove": [], "ledger": [], "result": [], "alert": []}

        class _Db:
            def __init__(self, row=None):
                self.row = row

            def cursor(self):
                return self

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=()):
                pass

            def fetchone(self):
                return self.row

            def close(self):
                pass

        z._get_db = lambda: _Db(dict(target_row, enabled=1, previewed_at=_dt(2026, 12, 20)))

        class _No:
            def __enter__(self):
                return None

            def __exit__(self, *a):
                return False

        z._remote_session = lambda t: _No()
        z._apply_add = lambda t, sid, name, ip: events["add"].append((name, ip))
        z._apply_remove = lambda t, sid, name, ip: events["remove"].append((name, ip))
        z._update_ledger = ledger_writer or (lambda *a: events["ledger"].append(a))
        z._record_sync_result = lambda tid, err: events["result"].append(err)
        z._maybe_alert = lambda t, err: events["alert"].append(err)
        z._sync_locked(target_row["id"])
        return events

    ev = run_sync(
        dict(target, publish_ipv6=1, sources="leases"),
        [{"name": "gone", "ip": "fd00:1::11", "source": "lease", "family": 6}],
        [("gone", "fd00:1::11")],
        world,
        [],
    )
    check(
        sorted(ev["add"]) == [("cam", "fd00:1::50"), ("nas", "fd00:1::10")]
        and ev["remove"] == [("gone", "fd00:1::11")]
        and ev["result"] == [""],
        f"_sync_locked (1.3.0): the AAAA records are added and the one whose lease went is removed (got {ev})",
    )
    up4, rem4, up6, rem6 = ev["ledger"][0][1:]
    check(
        up4 == []
        and rem4 == []
        and sorted(up6) == [("cam", "fd00:1::50", "lease"), ("nas", "fd00:1::10", "lease")]
        and rem6 == ["gone"],
        f"_sync_locked (1.3.0): the ledger is told which of them are AAAA (got {ev['ledger']})",
    )
    ev = run_sync(
        dict(target, publish_ipv6=0, sources="leases"),
        [],
        [],
        world,
        [],
    )
    check(
        ev["add"] == [] and ev["remove"] == [] and not any(ev["ledger"][0][1:]) and ev["result"] == [""],
        f"_sync_locked (1.3.0): the switch off with no AAAA record is a sync that does nothing for IPv6 (got {ev})",
    )

    # ── the ledger write that is no longer swallowed ────────────────────────────
    class _Fail(Exception):
        pass

    class _FailDb:
        def __init__(self):
            self.rolled = False
            self.committed = False

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            if sql.startswith("INSERT"):
                raise _Fail("Data too long for column 'ip'")

        def commit(self):
            self.committed = True

        def close(self):
            pass

    z = load_plugin()
    z._get_db = lambda: _FailDb()
    try:
        z._update_ledger(4, [("nas", "10.0.0.5", "lease")], [])
        got = "no error"
    except z._LedgerWriteFailed:
        got = "raised"
    check(
        got == "raised",
        f"_update_ledger (1.3.0): a write that fails raises _LedgerWriteFailed, it is no longer logged and forgotten (got {got})",
    )

    zz = make([], [], [], [])
    zz._leases4_of_subnet = lambda sid: [{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]
    events = {"result": [], "alert": []}

    class _Db2:
        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, *a):
            pass

        def fetchone(self):
            return dict(target, enabled=1, previewed_at=_dt(2026, 12, 20), sources="leases")

        def close(self):
            pass

    class _No2:
        def __enter__(self):
            return None

        def __exit__(self, *a):
            return False

    zz._get_db = lambda: _Db2()
    zz._remote_session = lambda t: _No2()
    zz._apply_add = lambda t, sid, name, ip: None
    zz._apply_remove = lambda t, sid, name, ip: None

    def raise_failed(*a):
        raise zz._LedgerWriteFailed()

    zz._update_ledger = raise_failed
    zz._record_sync_result = lambda tid, err: events["result"].append(err)
    zz._maybe_alert = lambda t, err: events["alert"].append(err)
    zz._sync_locked(4)
    check(
        events["result"] == [zz._LEDGER_WRITE_FAILED] and events["alert"] == [zz._LEDGER_WRITE_FAILED],
        f"_sync_locked (1.3.0): a ledger write that failed is a failed sync with its own sentence, recorded and alerted (got {events})",
    )

    # the statements of a good write: one transaction, per family, removals first
    z = load_plugin()
    fdb = FakeDBLite()
    z._get_db = lambda: fdb
    z._update_ledger(7, [("nas", "10.0.0.6", "lease")], ["nas"], [("nas", "fd00::6", "lease")], ["tv"])
    kinds = [(s[0], s[2][-1] if s[0] == "INSERT" else s[2][2]) for s in fdb.statements]
    check(
        kinds == [("DELETE", 4), ("INSERT", 4), ("DELETE", 6), ("INSERT", 6)] and fdb.committed == 1,
        f"_update_ledger (1.3.0): one commit, each family's removals before its upserts, the family in every statement (got {kinds})",
    )

    # ── BU17: a 200 that is not the server's list ────────────────────────────────
    r = load_plugin()
    ph = {"url": "http://pi", "allow_self_signed": 0}
    ag = {"url": "http://ag", "domain": "lan", "allow_self_signed": 0, "credential": ""}
    bodies_pihole = (
        ("a login page (not JSON)", r.NOT_JSON),
        ("an empty body", r.NOT_JSON),
        ("JSON null", None),
        ("an empty object", {}),
        ("a list", []),
        ("an object with no config", {"took": 0.1}),
        ("config with no dns", {"config": {}}),
        ("dns with no hosts", {"config": {"dns": {}}}),
        ("hosts that is not a list", {"config": {"dns": {"hosts": "10.0.0.5 nas"}}}),
        ("a host that is no text (1.3.1)", {"config": {"dns": {"hosts": ["10.0.0.5 nas", 7]}}}),
        ("a host that is a null (1.3.1)", {"config": {"dns": {"hosts": [None]}}}),
    )
    for label, body in bodies_pihole:
        r._http_call = lambda method, url, body=body, **kw: (200, body)
        try:
            got = r._pihole_fetch_remote(ph, None)
        except r._SyncError as e:
            got = f"error: {e}"
        check(
            isinstance(got, str) and got.startswith("error: Pi-hole answered, but not with its list"),
            f"_pihole_fetch_remote (BU17): a 200 with {label} is a failed read, not an empty server (got {got!r})",
        )
    r._http_call = lambda method, url, **kw: (200, {"config": {"dns": {"hosts": []}}})
    check(
        r._pihole_fetch_remote(ph, None) == set(),
        "_pihole_fetch_remote (BU17): the server's real empty list is an empty server",
    )
    r._http_call = lambda method, url, **kw: (
        200,
        {"config": {"dns": {"hosts": ["10.0.0.5 nas", "FD00::5 nas", "junk"]}}},
    )
    check(
        r._pihole_fetch_remote(ph, None) == {("nas", "10.0.0.5"), ("nas", "fd00::5")},
        "_pihole_fetch_remote (1.3.0): an IPv6 line is a pair in the compressed form; a line of text that is no record is left alone (a foreign one)",
    )
    bodies_adguard = (
        ("a login page (not JSON)", r.NOT_JSON),
        ("an empty body", r.NOT_JSON),
        ("an object", {"error": "no"}),
        ("a string", "ok"),
        ("a list of text", ["nas.lan"]),
        ("a list with a number", [{"domain": "nas.lan", "answer": "10.0.0.5"}, 3]),
        ("an entry with no answer (1.3.1)", [{"domain": "x.lan"}]),
        ("an entry with no domain (1.3.1)", [{"answer": "10.0.0.5"}]),
        ("an answer that is no text (1.3.1)", [{"domain": "x.lan", "answer": 5}]),
        ("a domain that is no text (1.3.1)", [{"domain": None, "answer": "10.0.0.5"}]),
        (
            "one good entry and one with no answer (1.3.1)",
            [{"domain": "nas.lan", "answer": "10.0.0.5"}, {"domain": "x.lan"}],
        ),
    )
    for label, body in bodies_adguard:
        r._http_call = lambda method, url, body=body, **kw: (200, body)
        try:
            got = r._adguard_fetch_remote(ag)
        except r._SyncError as e:
            got = f"error: {e}"
        check(
            isinstance(got, str) and got.startswith("error: AdGuard Home answered, but not with its list"),
            f"_adguard_fetch_remote (BU17): a 200 with {label} is a failed read, not an empty server (got {got!r})",
        )
    r._http_call = lambda method, url, **kw: (200, [])
    check(
        r._adguard_fetch_remote(ag) == set(),
        "_adguard_fetch_remote (BU17): the server's real empty list is an empty server",
    )
    r._http_call = lambda method, url, **kw: (200, None)
    try:
        got = "set()" if r._adguard_fetch_remote(ag) == set() else "other"
    except r._SyncError:
        got = "error"
    check(got == EXPECT_ADGUARD_NULL, f"_adguard_fetch_remote (BU17): JSON null is {EXPECT_ADGUARD_NULL} (got {got})")
    r._http_call = lambda method, url, **kw: (
        200,
        [
            {"domain": "nas.lan", "answer": "FD00:0:0::5", "enabled": True},
            {"domain": "nas.lan", "answer": "10.0.0.5"},
            {"domain": "alias.lan", "answer": "nas.lan"},
        ],
    )
    got = r._adguard_fetch_remote(ag)
    check(
        got == {("nas", "fd00::5"), ("nas", "10.0.0.5"), ("alias", "nas.lan")},
        f"_adguard_fetch_remote (1.3.0): an IPv6 answer is in the compressed form, an IPv4 answer and a name as they were (got {got})",
    )
    # a failed read stops the sync before any call: nothing is removed
    z = make([{"name": "nas", "ip": "10.0.0.5", "source": "lease", "family": 4}], [])
    z._leases4_of_subnet = lambda sid: []
    z._fetch_remote = lambda target, sid=None: r._pihole_fetch_remote(ph, None)
    r._http_call = lambda method, url, **kw: (200, r.NOT_JSON)
    z._http_call = r._http_call
    z._pihole_fetch_remote = r._pihole_fetch_remote
    z._fetch_remote = lambda target, sid=None: (_ for _ in ()).throw(
        z._SyncError("Pi-hole answered, but not with its list")
    )
    ev = run_sync_with(z, dict(target, sources="leases"))
    check(
        ev["add"] == []
        and ev["remove"] == []
        and ev["ledger"] == []
        and ev["result"]
        and "answered, but not" in ev["result"][0],
        f"_sync_locked (BU17): a failed read of the server's list removes and adds nothing (got {ev})",
    )

    # ── the switch: the form, the toggle and what a viewer or a hidden server gets ─
    t = load_plugin()
    saved = []
    t.flash = lambda msg, cat="message": saved.append((cat, msg))
    t.redirect = lambda where: "redirect"
    t.url_for = lambda endpoint, **kw: endpoint
    t._audit = lambda *a: None
    t._can = lambda sid: True
    t._touch_target = lambda tid: saved.append(("touched", tid))
    row = {
        "id": 3,
        "name": "dns",
        "kind": "adguard",
        "subnet_ids": "[1]",
        "enabled": 1,
        "previewed_at": _dt(2026, 12, 20),
        "publish_ipv6": 0,
    }
    t._load_target = lambda tid: dict(row)
    fdb = FakeDBLite()
    t._get_db = lambda: fdb
    t._ipv6_enabled = lambda: False
    t.current_user.role = "admin"
    t.request = types.SimpleNamespace(form=_Form({"publish_ipv6": "1"}), args={})
    t.toggle_ipv6(3)
    check(
        fdb.statements == [] and any("IPv6 is off in Jen" in m for _c, m in saved),
        f"toggle_ipv6: turning the switch ON while IPv6 is off in Jen is refused and writes nothing (got {saved})",
    )
    saved.clear()
    t._ipv6_enabled = lambda: True
    t.request = types.SimpleNamespace(form=_Form({"publish_ipv6": "1"}), args={})
    t.toggle_ipv6(3)
    check(
        [(s[0], s[2]) for s in fdb.statements] == [("UPDATE", (3,))]
        and "publish_ipv6=1, previewed_at=NULL" in fdb.statements[0][1]
        and fdb.committed == 1
        and not any(x[0] == "touched" for x in saved),
        f"toggle_ipv6: turning it ON clears the preview, so the next sync waits for one (got {fdb.statements})",
    )
    saved.clear()
    row["publish_ipv6"] = 1
    fdb = FakeDBLite()
    t._get_db = lambda: fdb
    t._ipv6_enabled = lambda: False
    t.request = types.SimpleNamespace(form=_Form({"publish_ipv6": "0"}), args={})
    t.toggle_ipv6(3)
    check(
        "publish_ipv6=0" in fdb.statements[0][1]
        and "previewed_at" not in fdb.statements[0][1]
        and ("touched", 3) in saved,
        f"toggle_ipv6: turning it OFF needs no IPv6 in Jen, keeps the preview and asks for a sync that removes the AAAA records (got {fdb.statements}, {saved})",
    )
    # (1.3.1, R8) a click from a stale page: the form asks for the state the row is in already, or says nothing, and nothing is changed
    for label, field, now in (
        ("the page drew ON (switch on) but the row is on already", {"publish_ipv6": "1"}, 1),
        ("the page drew OFF but the row is off already", {"publish_ipv6": "0"}, 0),
        ("a post with no field", {}, 1),
        ("a post with a field that is neither 0 nor 1", {"publish_ipv6": "yes"}, 0),
    ):
        saved.clear()
        row["publish_ipv6"] = now
        fdb = FakeDBLite()
        t._get_db = lambda fdb=fdb: fdb
        t._ipv6_enabled = lambda: True
        t.request = types.SimpleNamespace(form=_Form(field), args={})
        t.toggle_ipv6(3)
        check(
            fdb.statements == []
            and not any(x[0] == "touched" for x in saved)
            and any("nothing was changed" in m for _c, m in saved),
            f"toggle_ipv6 (1.3.1): {label}: nothing is written, nothing is removed, and it says so (got {fdb.statements}, {saved})",
        )
    saved.clear()
    fdb = FakeDBLite()
    t._get_db = lambda: fdb
    t._can = lambda sid: sid is not None and sid == 2
    t.request = types.SimpleNamespace(form=_Form({"publish_ipv6": "1"}), args={})
    t.toggle_ipv6(3)
    check(
        fdb.statements == [] and any("not found" in m for _c, m in saved),
        f"toggle_ipv6: a DNS server in subnets the caller cannot see is 'not found' and nothing is written (got {saved})",
    )
    saved.clear()
    t._can = lambda sid: True
    t.current_user.role = "viewer"
    GATE_CALLS.clear()
    fdb = FakeDBLite()
    t._get_db = lambda: fdb
    t.toggle_ipv6(3)
    check(
        fdb.statements == [] and GATE_CALLS and GATE_CALLS[0][0] == "flash",
        "toggle_ipv6: a viewer is refused by the write gate, nothing is written",
    )
    t.current_user.role = "admin"


class FakeDBLite:
    """A database that records its statements: (VERB, sql, params)."""

    def __init__(self):
        self.statements = []
        self.committed = 0

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        self.statements.append((sql.split()[0].upper(), sql, params))

    def fetchone(self):
        return None

    def fetchall(self):
        return []

    def commit(self):
        self.committed += 1

    def close(self):
        pass


def run_sync_with(z, target_row):
    """Run `_sync_locked` of a prepared plugin copy `z` with its remote session, calls and ledger recorded."""
    from datetime import datetime as _dt

    events = {"add": [], "remove": [], "ledger": [], "result": [], "alert": []}

    class _Db:
        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            pass

        def fetchone(self):
            return dict(target_row, enabled=1, previewed_at=_dt(2026, 12, 20))

        def close(self):
            pass

    class _No:
        def __enter__(self):
            return None

        def __exit__(self, *a):
            return False

    z._get_db = lambda: _Db()
    z._remote_session = lambda t: _No()
    z._apply_add = lambda t, sid, name, ip: events["add"].append((name, ip))
    z._apply_remove = lambda t, sid, name, ip: events["remove"].append((name, ip))
    z._update_ledger = lambda *a: events["ledger"].append(a)
    z._record_sync_result = lambda tid, err: events["result"].append(err)
    z._maybe_alert = lambda t, err: events["alert"].append(err)
    z._sync_locked(target_row["id"])
    return events


# a real AdGuard Home with no rewrite answers `[]` (lane F, FACTS.md Q1), so JSON null is not its list
EXPECT_ADGUARD_NULL = "error"


def final_names_checks():
    """(1.3.2, DO) One name is one client, asserted over the FINAL names (a suffixed `nasr-2` too), not only the bare ones: the
    named cases of the pass on 1.3.1, the DUID's hardware address, and a property over generated worlds."""
    import random

    p = load_plugin()

    # the pass's case: A `nasr`=X, `nasr-2`=Y; an IPv6-only client literally named `nasr-2`
    a_pairs = [("10.0.0.21", "nasr"), ("10.0.0.22", "nasr")]
    a_macs = {"10.0.0.21": "0200000000A1", "10.0.0.22": "0200000000B2"}
    got, skip = p.decide_aaaa_names(a_pairs, a_macs, [("2001:db8::22", "nasr-2")], {"2001:db8::22": "0200000000C3"})
    check(
        got == [] and [s[0] for s in skip] == ["2001:db8::22"] and "shared by more than one client" in skip[0][2],
        f"decide_aaaa_names (1.3.2): an AAAA literally named like a suffixed A name of another client is skipped (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names(a_pairs, a_macs, [("2001:db8::22", "nasr-2")], {})
    check(
        got == [] and len(skip) == 1,
        f"decide_aaaa_names (1.3.2): the same with no hardware address known is skipped, it cannot be shown to be the same client (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names(
        a_pairs, a_macs, [("2001:db8::22", "nasr-2")], {"2001:db8::22": "02:00:00:00:00:b2"}
    )
    check(
        got == [("2001:db8::22", "nasr-2")] and skip == [],
        f"decide_aaaa_names (1.3.2): the same name from the client that owns that suffixed A record (same MAC) is kept (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names(a_pairs, a_macs, [("2001:db8::5", "other-name")], {})
    check(
        got == [("2001:db8::5", "other-name")] and skip == [],
        "decide_aaaa_names (1.3.2): a name no A record ends with is untouched",
    )

    # the DUID's hardware address: DUID-LL (3) and DUID-LLT (1) carry one, DUID-EN (2) and DUID-UUID (4) none
    mac = "02AABBCCDDEE"
    check(
        p.duid_mac("00030001" + mac) == mac
        and p.duid_mac("00030001" + mac.lower()) == mac
        and p.duid_mac("000100012F3C4D5E" + mac) == mac,
        "duid_mac: a DUID-LL and a DUID-LLT of an Ethernet link layer give the hardware address, in capitals",
    )
    check(
        p.duid_mac("0002000009BFAABBCCDD") == ""
        and p.duid_mac("00040102030405060708090A0B0C0D0E0F10") == ""
        and p.duid_mac("00030006" + mac) == ""
        and p.duid_mac("00030001" + mac[:-2]) == ""
        and p.duid_mac("") == ""
        and p.duid_mac(None) == ""
        and p.duid_mac("0003000" + "1ZZ" + mac) == "",
        "duid_mac: a DUID-EN, a DUID-UUID, another link layer, a short one, an empty one and junk give none",
    )
    m6 = {1: {"paired_subnet4_id": 1}}

    def lease6(addr, duid, mac_hex=""):
        return {
            "address": addr,
            "prefix_len": 128,
            "lease_type": "IA_NA",
            "duid_hex": duid,
            "iaid": 1,
            "mac_hex": mac_hex,
            "hostname": "nas",
            "subnet_id": 1,
        }

    for label, duid, hw, want in (
        ("a DUID-LL", "00030001" + mac, "", mac),
        ("a DUID-LLT", "000100012F3C4D5E" + mac, "", mac),
        ("a DUID-EN", "0002000009BFAABBCCDD", "", None),
        ("a DUID-UUID", "00040102030405060708090A0B0C0D0E0F10", "", None),
        ("a DUID-LL and another captured hardware address", "00030001" + mac, "020000000032", "020000000032"),
    ):
        got_macs = {}
        p.pick_candidates6([lease6("fd00:1::9", duid, hw)], [], {1}, m6, got_macs)
        check(
            got_macs.get("fd00:1::9") == want,
            f"pick_candidates6 (1.3.2): the hardware address of a lease with {label} is {want} (got {got_macs.get('fd00:1::9')})",
        )

    # the property: over generated worlds, one name is one client in the FINAL names
    rng = random.Random(1302)
    names = ["nas", "nas-2", "nas-3", "cam", "tv"]
    bad = []
    for world in range(3000):
        clients = []
        for index in range(rng.randint(1, 6)):
            has_mac = rng.random() < 0.6
            clients.append(
                {
                    "mac": f"0200000000{index:02X}" if has_mac else "",
                    "v4": rng.choice(names) if rng.random() < 0.75 else None,
                    "v6": rng.choice(names) if rng.random() < 0.75 else None,
                    "known6": has_mac
                    and rng.random() < 0.8,  # the AAAA's MAC is known (a lease that captured it, a DUID-LL)
                    "known4": has_mac and rng.random() < 0.8,
                    "ip4": f"10.0.0.{10 + index}",
                    "ip6": f"2001:db8::{10 + index:x}",
                }
            )
        a_pairs = [(c["ip4"], c["v4"]) for c in clients if c["v4"]]
        a_macs = {c["ip4"]: c["mac"] for c in clients if c["v4"] and c["known4"]}
        v6_pairs = [(c["ip6"], c["v6"]) for c in clients if c["v6"]]
        v6_macs = {c["ip6"]: c["mac"] for c in clients if c["v6"] and c["known6"]}
        got, _skip = p.decide_aaaa_names(a_pairs, a_macs, v6_pairs, v6_macs)
        a_final = {ip: name for (ip, _b), (_i, name) in zip(a_pairs, p.dedupe_names(a_pairs), strict=True)}
        if len(set(a_final.values())) != len(a_final):
            bad.append((world, "the A half gave one final name to two addresses", a_final))
            continue
        typed = {name for _ip, name in a_pairs}
        if any(a_final[ip] != name and a_final[ip] in typed for ip, name in a_pairs):
            bad.append((world, "a suffixed name took a name another client typed", a_final))
            continue
        finals = [name for _ip, name in got]
        if len(finals) != len(set(finals)):
            bad.append((world, "an AAAA final name twice", got))
            continue
        for ip6, final in got:
            me = next(c for c in clients if c["ip6"] == ip6)
            for ip4, a_name in a_final.items():
                if a_name != final:
                    continue
                other = next(c for c in clients if c["ip4"] == ip4)
                same_mac = bool(me["mac"]) and me["known6"] and other["known4"] and me["mac"] == other["mac"]
                uncontested = (
                    other["v4"] == me["v6"]
                    and sum(1 for pair in a_pairs if pair[1] == me["v6"]) == 1
                    and sum(1 for pair in v6_pairs if pair[1] == me["v6"]) == 1
                    and not (me["known6"] and other["known4"] and me["mac"] != other["mac"])
                )
                if not (same_mac or uncontested):
                    bad.append(
                        (world, f"{ip6} took {final}, the A name of {ip4}, and cannot be shown to be that client", got)
                    )
        for c in (
            clients
        ):  # a client with one name in both families and both MACs known always gets its own A record's final name
            if (
                c["v6"]
                and c["v6"] == c["v4"]
                and c["known6"]
                and c["known4"]
                and c["mac"]
                and (c["ip6"], a_final[c["ip4"]]) not in got
            ):
                bad.append((world, f"{c['ip6']} did not take its own A record's name {a_final[c['ip4']]}", got))
    check(
        not bad,
        f"decide_aaaa_names (1.3.2): one name is one client over 3000 generated worlds, and the A names are unique and never take a typed name (first failures: {bad[:2]})",
    )


def main():
    p = load_plugin()

    # ── name normalisation ───────────────────────────────────────────────────
    check(p.normalize_name("NAS") == ("nas", None), "normalize_name: uppercase lower-cased")
    check(p.normalize_name("my_nas") == ("my-nas", None), "normalize_name: underscore mapped to hyphen")
    check(p.normalize_name("  nas  ") == ("nas", None), "normalize_name: surrounding whitespace stripped")
    name, reason = p.normalize_name("")
    check(name is None and reason == "empty hostname", "normalize_name: empty string refused with a reason")
    name, reason = p.normalize_name("na$s")
    check(name is None and "not a valid DNS label" in reason, "normalize_name: illegal character refused")
    name, reason = p.normalize_name("-nas")
    check(name is None, "normalize_name: leading hyphen refused (not a valid RFC-1123 label)")
    check(p.normalize_name("a" * 63)[0] == "a" * 63, "normalize_name: a 63-char label is the max allowed")
    check(p.normalize_name("a" * 64)[0] is None, "normalize_name: a 64-char label is refused")

    # ── dedupe by ascending IP, lowest IP keeps the bare name ────────────────
    deduped = p.dedupe_names([("10.0.0.5", "nas"), ("10.0.0.2", "nas"), ("10.0.0.9", "printer")])
    check(
        sorted(deduped) == sorted([("10.0.0.5", "nas-2"), ("10.0.0.2", "nas"), ("10.0.0.9", "printer")]),
        f"dedupe_names: lowest IP keeps the bare name, higher IPs get -2, -3 (got {deduped})",
    )
    three_way = p.dedupe_names([("10.0.0.30", "x"), ("10.0.0.10", "x"), ("10.0.0.20", "x")])
    by_ip = dict(three_way)
    check(
        by_ip["10.0.0.10"] == "x" and by_ip["10.0.0.20"] == "x-2" and by_ip["10.0.0.30"] == "x-3",
        f"dedupe_names: a three-way collision suffixes deterministically by ascending IP (got {three_way})",
    )
    no_collision = p.dedupe_names([("10.0.0.1", "a"), ("10.0.0.2", "b")])
    check(no_collision == [("10.0.0.1", "a"), ("10.0.0.2", "b")], "dedupe_names: no collision leaves names untouched")

    # ── (1.3.1, R4) decide_aaaa_names: one name is one client, for both families ──
    two_a = [("10.0.0.5", "nas"), ("10.0.0.9", "nas")]  # nas -> .5, nas-2 -> .9
    two_a_macs = {"10.0.0.5": "BB0000000002", "10.0.0.9": "AA0000000001"}
    got, skip = p.decide_aaaa_names(two_a, two_a_macs, [("2001:db8::9", "nas")], {})
    check(
        got == [] and [s[0] for s in skip] == ["2001:db8::9"] and "shared by more than one client" in skip[0][2],
        f"decide_aaaa_names: a name two clients send and an AAAA with no known client is skipped with the reason (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names(two_a, two_a_macs, [("2001:db8::9", "nas")], {"2001:db8::9": "AA0000000001"})
    check(
        got == [("2001:db8::9", "nas-2")] and skip == [],
        f"decide_aaaa_names: an AAAA whose MAC is the MAC of an A takes that A record's final name (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names(two_a, two_a_macs, [("2001:db8::9", "nas")], {"2001:db8::9": "bb:00:00:00:00:02"})
    check(
        got == [("2001:db8::9", "nas")] and skip == [],
        f"decide_aaaa_names: the MAC is compared without separators or case, and the lowest A keeps the bare name (got {got})",
    )
    got, skip = p.decide_aaaa_names([("10.0.0.5", "nas")], {}, [("2001:db8::5", "nas")], {})
    check(
        got == [("2001:db8::5", "nas")] and skip == [],
        f"decide_aaaa_names: one A, one AAAA, no MACs is the uncontested case and keeps the bare name as 1.3.0 did (got {got})",
    )
    got, skip = p.decide_aaaa_names(
        [("10.0.0.5", "nas")], {"10.0.0.5": "BB0000000002"}, [("2001:db8::9", "nas")], {"2001:db8::9": "AA0000000001"}
    )
    check(
        got == [] and len(skip) == 1,
        f"decide_aaaa_names: one A of one MAC and one AAAA of another is two clients: skipped (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names([("10.0.0.5", "nas")], {"10.0.0.5": "BB0000000002"}, [("2001:db8::9", "nas")], {})
    check(
        got == [("2001:db8::9", "nas")] and skip == [],
        "decide_aaaa_names: only one MAC known is not two different MACs",
    )
    got, skip = p.decide_aaaa_names([], {}, [("2001:db8::1", "solo")], {})
    check(
        got == [("2001:db8::1", "solo")] and skip == [],
        "decide_aaaa_names: a client with an AAAA and no A keeps its name",
    )
    got, skip = p.decide_aaaa_names([], {}, [("2001:db8::1", "twin"), ("2001:db8::2", "twin")], {})
    check(
        got == [] and len(skip) == 2,
        f"decide_aaaa_names: two AAAA of one name with no A and no MAC are never suffixed on their own (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names(
        [("10.0.0.5", "cam")],
        {"10.0.0.5": "AA0000000001"},
        [("2001:db8::7", "cam"), ("2001:db8::3", "cam")],
        {"2001:db8::7": "AA0000000001", "2001:db8::3": "AA0000000001"},
    )
    check(
        got == [("2001:db8::3", "cam")] and [s[0] for s in skip] == ["2001:db8::7"],
        f"decide_aaaa_names: two AAAA of one client under one name: the lowest is the record, the other is skipped (got {got}, {skip})",
    )
    got, skip = p.decide_aaaa_names(
        [("10.0.0.5", "a"), ("10.0.0.6", "b")], {}, [("2001:db8::5", "a"), ("2001:db8::6", "b")], {}
    )
    check(
        got == [("2001:db8::5", "a"), ("2001:db8::6", "b")] and skip == [],
        "decide_aaaa_names: names that are not shared are untouched",
    )
    # ── (1.3.2) dedupe_names: a suffix never lands on a name a client typed or one already given ──
    got = p.dedupe_names([("10.0.0.12", "nas"), ("10.0.0.13", "nas"), ("10.0.0.14", "nas-2")])
    check(
        got == [("10.0.0.12", "nas"), ("10.0.0.13", "nas-3"), ("10.0.0.14", "nas-2")],
        f"dedupe_names (1.3.2): nas, nas, nas-2 gives nas, nas-3, nas-2; the client that typed nas-2 keeps it (got {got})",
    )
    got = p.dedupe_names([("10.0.0.30", "x"), ("10.0.0.10", "x"), ("10.0.0.20", "x"), ("10.0.0.15", "x-2")])
    check(
        sorted(name for _ip, name in got) == ["x", "x-2", "x-3", "x-4"]
        and dict(got)["10.0.0.10"] == "x"
        and dict(got)["10.0.0.15"] == "x-2",
        f"dedupe_names (1.3.2): the lowest ip keeps the bare name, a typed suffixed name keeps itself, the rest take the next free number (got {got})",
    )
    got = p.dedupe_names([("10.0.0.14", "nas-2"), ("10.0.0.13", "nas"), ("10.0.0.12", "nas")])
    check(
        got == [("10.0.0.14", "nas-2"), ("10.0.0.13", "nas-3"), ("10.0.0.12", "nas")],
        f"dedupe_names (1.3.2): the answer does not depend on the order of the input (got {got})",
    )
    # an upgrade: a server that holds 1.3.1's duplicate. The A half now wants nas-2 for the client that typed it and nas-3 for the other.
    desired_new = {
        name: ip
        for name, (ip, _s) in p.normalize_desired(
            {"10.0.0.12": ("nas", "lease"), "10.0.0.13": ("nas", "lease"), "10.0.0.14": ("nas-2", "lease")}
        )[0].items()
    }
    plan = p.plan_sync(
        desired_new, {"nas": "10.0.0.12", "nas-2": "10.0.0.13"}, {("nas", "10.0.0.12"), ("nas-2", "10.0.0.13")}
    )
    check(
        plan["add"] == [("nas-3", "10.0.0.13")]
        and plan["update"] == [("nas-2", "10.0.0.14")]
        and plan["remove"] == []
        and plan["present"] == [],
        f"plan_sync (1.3.2): a ledger that holds 1.3.1's `nas-2` of the wrong client has it updated to the client that typed it and the other gets `nas-3` (got {plan})",
    )
    plan = p.plan_sync(
        desired_new, {"nas": "10.0.0.12", "nas-2": "10.0.0.14"}, {("nas", "10.0.0.12"), ("nas-2", "10.0.0.14")}
    )
    check(
        plan["add"] == [("nas-3", "10.0.0.13")] and plan["update"] == [] and plan["remove"] == [],
        f"plan_sync (1.3.2): a ledger that already holds the typed client's `nas-2` only gains `nas-3` (got {plan})",
    )
    final_names_checks()

    # ── build_desired: source priority reservation > lease > ipam ───────────
    desired = p.build_desired(
        {"leases", "reservations", "ipam"},
        leases=[{"ip": "10.0.0.5", "hostname": "from-lease"}, {"ip": "10.0.0.9", "hostname": "lease-only"}],
        reservations=[{"ip": "10.0.0.5", "hostname": "from-reservation"}],
        ipam_entries=[{"ip": "10.0.0.5", "hostname": "from-ipam"}, {"ip": "10.0.0.1", "hostname": "ipam-only"}],
    )
    check(
        desired["10.0.0.5"] == ("from-reservation", "reservation"),
        f"build_desired: reservation beats lease and ipam for the same ip (got {desired['10.0.0.5']})",
    )
    check(desired["10.0.0.9"] == ("lease-only", "lease"), "build_desired: lease-only ip keeps its lease hostname")
    check(desired["10.0.0.1"] == ("ipam-only", "ipam"), "build_desired: ipam-only ip keeps its ipam hostname")
    desired_no_ipam = p.build_desired(
        {"leases"},
        leases=[{"ip": "10.0.0.1", "hostname": "a"}],
        reservations=[],
        ipam_entries=[{"ip": "10.0.0.2", "hostname": "b"}],
    )
    check("10.0.0.2" not in desired_no_ipam, "build_desired: a source not in sources_enabled contributes nothing")

    # ── normalize_desired: chains normalize_name + dedupe_names, keeps source ─
    normd, skipped = p.normalize_desired(
        {"10.0.0.5": ("NAS", "reservation"), "10.0.0.9": ("na$s", "lease"), "10.0.0.2": ("nas", "ipam")}
    )
    check(
        skipped == [("10.0.0.9", "na$s", "'na$s' is not a valid DNS label")],
        f"normalize_desired: invalid raw name skipped with a reason (got {skipped})",
    )
    check(
        normd == {"nas": ("10.0.0.2", "ipam"), "nas-2": ("10.0.0.5", "reservation")},
        f"normalize_desired: collision suffixed after normalisation, source preserved per ip (got {normd})",
    )

    # ── the planner + the foreign-record invariant ───────────────────────────
    plan = p.plan_sync(
        desired={"nas": "10.0.0.5", "printer": "10.0.0.9"},
        ledger={"nas": "10.0.0.5", "old-host": "10.0.0.1"},
        remote={("nas", "10.0.0.5"), ("someone-elses-record", "10.0.0.77")},
    )
    check(
        plan["add"] == [("printer", "10.0.0.9")],
        f"plan_sync: a name in desired but not the ledger is an add (got {plan['add']})",
    )
    check(plan["update"] == [], "plan_sync: unchanged desired/ledger/remote produces no update")
    check(
        plan["remove"] == ["old-host"], f"plan_sync: a ledger name no longer desired is a remove (got {plan['remove']})"
    )
    check(
        "someone-elses-record" not in plan["remove"],
        "plan_sync: THE INVARIANT — a foreign record in `remote` but not `ledger` is never proposed for removal",
    )
    ip_changed = p.plan_sync(desired={"nas": "10.0.0.6"}, ledger={"nas": "10.0.0.5"}, remote={("nas", "10.0.0.5")})
    check(ip_changed["update"] == [("nas", "10.0.0.6")], "plan_sync: a changed ip for an existing name is an update")
    drifted = p.plan_sync(desired={"nas": "10.0.0.5"}, ledger={"nas": "10.0.0.5"}, remote=set())
    check(
        drifted["update"] == [("nas", "10.0.0.5")],
        "plan_sync: ledger matches desired but the remote record vanished -> re-propose as an update",
    )

    # ── 1.1.4 (DS-1): a wanted pair that is already on the server and not in the ledger is somebody's own ──
    class Server:
        """AdGuard Home's two calls as its source has them: add appends without a duplicate check, delete drops EVERY equal entry."""

        def __init__(self, entries):
            self.entries = list(entries)

        def add(self, name, ip):
            self.entries.append((name, ip))

        def remove(self, name, ip):
            self.entries = [e for e in self.entries if e != (name, ip)]

    def old_plan_sync(desired, ledger, remote):
        # the 1.1.3 planner, written out: the control for the two checks below
        by_name = dict(remote)
        add, update = [], []
        for name, ip in desired.items():
            if name not in ledger:
                add.append((name, ip))
            elif ledger[name] != ip or by_name.get(name) != ip:
                update.append((name, ip))
        return {"add": add, "update": update, "remove": [n for n in ledger if n not in desired], "present": []}

    def lease_comes_and_goes(planner):
        server, ledger = Server([("nas", "10.0.0.5")]), {}
        for desired in ({"nas": "10.0.0.5"}, {}):
            plan = planner(desired, ledger, set(server.entries))
            ups, rems, _errs = p.apply_plan(plan, ledger, {}, server.add, server.remove)
            for name in rems:
                ledger.pop(name, None)
            for name, ip, _source in ups:
                ledger[name] = ip
        return server.entries

    check(
        lease_comes_and_goes(p.plan_sync) == [("nas", "10.0.0.5")],
        "plan_sync (DS-1): a hand-made record Jen also wanted is still on the server after the lease came and went",
    )
    check(
        lease_comes_and_goes(old_plan_sync) == [],
        "plan_sync (DS-1), the control: the 1.1.3 planner adds the hand-made record to the ledger and then deletes it",
    )
    already = p.plan_sync(desired={"nas": "10.0.0.5"}, ledger={}, remote={("nas", "10.0.0.5")})
    check(
        already == {"add": [], "update": [], "remove": [], "present": [("nas", "10.0.0.5")]},
        f"plan_sync (DS-1): the pair is reported as present and is in no list that is applied or ledgered (got {already})",
    )
    moved_onto = p.plan_sync(
        desired={"nas": "10.0.0.6"}, ledger={"nas": "10.0.0.5"}, remote={("nas", "10.0.0.5"), ("nas", "10.0.0.6")}
    )
    check(
        moved_onto == {"add": [], "update": [], "remove": ["nas"], "present": [("nas", "10.0.0.6")]},
        f"plan_sync (DS-1): the new address is already there by someone else's hand -> Jen removes its own old record only (got {moved_onto})",
    )
    server = Server([("nas", "10.0.0.5"), ("nas", "10.0.0.6")])
    ups, rems, errs = p.apply_plan(moved_onto, {"nas": "10.0.0.5"}, {}, server.add, server.remove)
    check(
        server.entries == [("nas", "10.0.0.6")] and ups == [] and rems == ["nas"] and not errs,
        f"apply_plan (DS-1): that plan removes Jen's old record, adds nothing and ledgers nothing (got {server.entries}, {ups}, {rems})",
    )

    # ── 1.1.4 (DS-7): a second record for a name Jen manages is not Jen's record having changed ──
    second = p.plan_sync(
        desired={"nas": "10.0.0.5"}, ledger={"nas": "10.0.0.5"}, remote={("nas", "10.0.0.5"), ("nas", "10.0.0.9")}
    )
    check(
        second == {"add": [], "update": [], "remove": [], "present": []},
        f"plan_sync (DS-7): a hand-made second address for the name plans nothing (got {second})",
    )
    check(
        old_plan_sync({"nas": "10.0.0.5"}, {"nas": "10.0.0.5"}, [("nas", "10.0.0.5"), ("nas", "10.0.0.9")])["update"]
        == [("nas", "10.0.0.5")],
        "plan_sync (DS-7), the control: read as one address per name, the last one winning, it is an update on every sync",
    )
    real_http_call = p._http_call
    p._http_call = lambda method, url, **kw: (
        200,
        {"config": {"dns": {"hosts": ["10.0.0.5 nas", "10.0.0.9 nas", "junk"]}}},
    )
    got = p._pihole_fetch_remote({"url": "http://pi", "allow_self_signed": 0}, None)
    check(
        got == {("nas", "10.0.0.5"), ("nas", "10.0.0.9")},
        f"_pihole_fetch_remote (DS-7): two lines for one name are two pairs (got {got})",
    )
    p._http_call = lambda method, url, **kw: (
        200,
        [
            {"domain": "nas.lan", "answer": "10.0.0.5"},
            {"domain": "nas.lan", "answer": "fd00::5"},
            {"domain": "elsewhere.example", "answer": "10.0.0.7"},
        ],
    )
    got = p._adguard_fetch_remote({"url": "http://ag", "domain": "lan", "allow_self_signed": 0, "credential": ""})
    check(
        got == {("nas", "10.0.0.5"), ("nas", "fd00::5")},
        f"_adguard_fetch_remote (DS-7): two rewrites for one name are two pairs, another domain is not listed (got {got})",
    )
    p._http_call = real_http_call

    # ── Pi-hole hosts-line parser ─────────────────────────────────────────────
    check(
        p.parse_pihole_hosts_line("10.0.0.5 nas") == ("10.0.0.5", "nas"), "parse_pihole_hosts_line: a well-formed line"
    )
    check(
        p.parse_pihole_hosts_line("  10.0.0.5   nas  ") == ("10.0.0.5", "nas"),
        "parse_pihole_hosts_line: surrounding/extra whitespace tolerated",
    )
    check(
        p.parse_pihole_hosts_line("not-an-ip nas") is None, "parse_pihole_hosts_line: a non-IP first field is refused"
    )
    check(
        p.parse_pihole_hosts_line("10.0.0.5") is None, "parse_pihole_hosts_line: a line with only one field is refused"
    )
    check(
        p.parse_pihole_hosts_line("10.0.0.5 two words") is None,
        "parse_pihole_hosts_line: more than two fields is refused",
    )
    check(p.parse_pihole_hosts_line("") is None, "parse_pihole_hosts_line: an empty line is refused")
    check(
        p.format_pihole_hosts_line("10.0.0.5", "nas") == "10.0.0.5 nas",
        "format_pihole_hosts_line: the inverse of the parser",
    )
    round_trip = p.parse_pihole_hosts_line(p.format_pihole_hosts_line("10.0.0.5", "nas"))
    check(round_trip == ("10.0.0.5", "nas"), "parse/format_pihole_hosts_line: round-trips")

    # ── AdGuard FQDN + Unbound export ─────────────────────────────────────────
    check(p.adguard_fqdn("nas", "lan") == "nas.lan", "adguard_fqdn: name + domain joined with a dot")
    export = p.unbound_export({"printer": "10.0.0.9", "nas": "10.0.0.5"}, "lan")
    check(
        export == 'local-data: "nas.lan. IN A 10.0.0.5"\nlocal-data: "printer.lan. IN A 10.0.0.9"\n',
        f"unbound_export: sorted, trailing-dot FQDN, one local-data line per record (got {export!r})",
    )
    check(p.unbound_export({}, "lan") == "", "unbound_export: no records is an empty string, not a stray newline")

    # ── debounce: a touch pushes the fire time out; ready only once quiet ────
    now = datetime(2026, 9, 24, 12, 0, 0)
    pending = p.debounce_schedule({}, 1, now, delay_s=10)
    check(pending == {1: now + timedelta(seconds=10)}, "debounce_schedule: first touch schedules delay_s out")
    pending = p.debounce_schedule(pending, 1, now + timedelta(seconds=5), delay_s=10)
    check(
        pending[1] == now + timedelta(seconds=15),
        f"debounce_schedule: a second touch during the window pushes the fire time further out (got {pending[1]})",
    )
    ready, remaining = p.debounce_ready(pending, now + timedelta(seconds=10))
    check(ready == [] and remaining == pending, "debounce_ready: not ready before its (pushed-out) fire time")
    ready, remaining = p.debounce_ready(pending, now + timedelta(seconds=15))
    check(ready == [1] and remaining == {}, "debounce_ready: ready exactly at its fire time, and removed from pending")
    multi = p.debounce_schedule(p.debounce_schedule({}, 1, now, 5), 2, now, 20)
    ready, remaining = p.debounce_ready(multi, now + timedelta(seconds=6))
    check(ready == [1] and 2 in remaining, "debounce_ready: only the target whose window has closed is ready")

    # ── subnet scope resolution at save time ──────────────────────────────────
    check(
        p.resolve_subnet_ids(None, {3, 1, 2}) == [1, 2, 3],
        "resolve_subnet_ids: 'all' resolves to the accessible set, sorted",
    )
    check(
        p.resolve_subnet_ids([1, 99], {1, 2}) == [1],
        "resolve_subnet_ids: an explicit selection is intersected with accessible",
    )
    check(
        p.resolve_subnet_ids([], {1, 2}) == [], "resolve_subnet_ids: an explicit empty selection stays empty, not 'all'"
    )

    # ── write gate — viewers can look at DNS Sync but not change it ─────────
    p.current_user.role = "viewer"
    check(p.is_admin_or_above() is False, "a viewer is not admin")
    for fn, args in (
        (p.add_target, ()),
        (p.toggle_target, (1,)),
        (p.delete_target, (1,)),
    ):
        GATE_CALLS.clear()
        try:
            answer = fn(*args)
            gated = True
        except Exception:
            answer, gated = None, False
        check(
            gated and answer == ("gate-redirect", "dns_sync.index") and GATE_CALLS == [("flash", p._VIEWER_MESSAGE)],
            f"{fn.__name__} refuses a viewer before touching the request (plugin_api.require_write: flash + redirect)",
        )
    # 1.1.3 - the one JSON route that used to flash on a role refusal answers JSON and flashes nothing
    GATE_CALLS.clear()
    p.jsonify = lambda payload: payload
    check(
        p.preview_target(1) == ({"ok": False, "error": p._VIEWER_MESSAGE}, 403) and GATE_CALLS == [],
        "preview_target refuses a viewer with a 403 JSON body and queues no flash",
    )
    p.current_user.role = "admin"
    check(p.is_admin_or_above() is True, "admin role restored for the rest of the run")

    # ── 1.0.2: the domain suffix is validated as DNS labels ──────────────────
    check(p.normalize_domain("") == ("lan", None), "normalize_domain: blank is the default `lan`")
    check(
        p.normalize_domain("  Home.Example.  ") == ("home.example", None), "normalize_domain: lower-cased, dots trimmed"
    )
    for bad in ("a..b", "lan; rm -rf", "-lan", "a b", "x" * 64, "ok." + "y" * 64):
        dom, reason = p.normalize_domain(bad)
        check(dom is None and reason, f"normalize_domain: {bad[:20]!r} is refused with a reason")
    check(p.normalize_domain("a" * 63)[0] == "a" * 63, "normalize_domain: 63 characters still fits the column")

    # ── 1.0.2: the two subnet predicates a target is judged by ────────────────
    only_one = lambda sid: sid == 1  # noqa: E731 - a subnet-restricted caller: subnet 1 only, None is not theirs
    everything = lambda sid: True  # noqa: E731 - an unrestricted caller
    check(
        p.target_visible([1, 2, 3], only_one) is True, "target_visible: ONE accessible subnet is enough to see a target"
    )
    check(p.target_visible([2, 3], only_one) is False, "target_visible: a target in no accessible subnet is invisible")
    check(
        p.target_visible([], only_one) is False, "target_visible: a target with no subnet is not a restricted caller's"
    )
    check(p.target_visible([], everything) is True, "target_visible: an unrestricted caller sees every target")
    check(
        p.target_manageable([1, 2, 3], only_one) is False, "target_manageable: needs EVERY subnet, not an intersection"
    )
    check(p.target_manageable([1], only_one) is True, "target_manageable: a target wholly inside the caller's subnets")
    check(p.target_manageable([], only_one) is False, "target_manageable: a target with no subnet is unrestricted-only")
    check(
        p.target_manageable([], everything) is True, "target_manageable: an unrestricted caller manages an empty scope"
    )

    # ── 1.0.2: an update REMOVES the stale record, then adds ─────────────────
    class Remote:
        """Pi-hole/AdGuard in miniature: a SET of (name, ip) lines — it keeps whatever it is given."""

        def __init__(self, lines):
            self.lines = set(lines)
            self.fail_remove = set()
            self.fail_add = set()

        def add(self, name, ip):
            if name in self.fail_add:
                raise p._SyncError("add refused")
            self.lines.add((name, ip))

        def remove(self, name, ip):
            if name in self.fail_remove:
                raise p._SyncError("remove refused")
            self.lines.discard((name, ip))

    remote = Remote({("nas", "10.0.0.5"), ("foreign", "10.0.0.77")})
    ledger = {"nas": "10.0.0.5"}
    plan = p.plan_sync({"nas": "10.0.0.6"}, ledger, {("nas", "10.0.0.5"), ("foreign", "10.0.0.77")})
    ups, rems, errs = p.apply_plan(plan, ledger, {"nas": "reservation"}, remote.add, remote.remove)
    check(
        remote.lines == {("nas", "10.0.0.6"), ("foreign", "10.0.0.77")},
        f"apply_plan: after an IP change the remote holds exactly ONE nas record and the foreign one is untouched (got {remote.lines})",
    )
    check(
        ups == [("nas", "10.0.0.6", "reservation")] and rems == ["nas"] and not errs,
        "apply_plan: reports the removal and the add",
    )

    remote = Remote({("nas", "10.0.0.5")})
    remote.fail_remove = {"nas"}
    ups, rems, errs = p.apply_plan(plan, ledger, {}, remote.add, remote.remove)
    check(
        remote.lines == {("nas", "10.0.0.5")},
        "apply_plan: a failed removal leaves the remote as it was — no second record is added",
    )
    check(not ups and not rems and len(errs) == 1, "apply_plan: a failed removal reports an error and delivers nothing")

    remote = Remote({("nas", "10.0.0.5")})
    remote.fail_add = {"nas"}
    ups, rems, errs = p.apply_plan(plan, ledger, {}, remote.add, remote.remove)
    check(
        not ups and rems == ["nas"] and len(errs) == 1,
        "apply_plan: removed but not added -> reported removed so the ledger row goes and the next sync is a plain add",
    )

    remote = Remote({("old", "10.0.0.1"), ("foreign", "10.0.0.9")})
    plan = p.plan_sync({}, {"old": "10.0.0.1"}, {("old", "10.0.0.1"), ("foreign", "10.0.0.9")})
    ups, rems, errs = p.apply_plan(plan, {"old": "10.0.0.1"}, {}, remote.add, remote.remove)
    check(
        remote.lines == {("foreign", "10.0.0.9")} and rems == ["old"],
        "apply_plan: a plain removal still removes only the ledger's record",
    )

    # ── a fake database, to see what the impure functions actually do ────────
    class FakeDB:
        def __init__(self, selects=None):
            self.statements = []
            self.selects = list(selects or [])
            self.committed = False

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            self.statements.append((sql.split()[0].upper(), sql, params))

        def fetchone(self):
            return self.selects.pop(0) if self.selects else None

        def fetchall(self):
            return self.selects.pop(0) if self.selects else []

        def commit(self):
            self.committed = True

        def close(self):
            pass

    fdb = FakeDB()
    p._get_db = lambda: fdb
    p._update_ledger(7, [("nas", "10.0.0.6", "lease")], ["nas"])
    kinds = [s[0] for s in fdb.statements]
    check(
        kinds == ["DELETE", "INSERT"] and fdb.committed,
        f"_update_ledger: removals are applied BEFORE upserts, so an update leaves the new row (got {kinds})",
    )

    # ── 1.0.2: one Pi-hole session per sync, logged out at the end ───────────
    calls = []
    real_http, real_sid = p._http_call, p._pihole_sid
    p._http_call = lambda method, url, **kw: (calls.append((method, url, kw.get("headers"))), (204, None))[1]
    p._pihole_sid = lambda target: "SID123"
    pihole = {"kind": "pihole", "url": "http://pi.hole", "allow_self_signed": 0}
    with p._remote_session(pihole) as sid:
        seen = sid
    check(seen == "SID123", "_remote_session: yields the one Pi-hole session id")
    check(
        calls == [("DELETE", "http://pi.hole/api/auth", {"X-FTL-SID": "SID123"})],
        f"_remote_session: logs the session out with DELETE /api/auth on the way out (got {calls})",
    )
    calls.clear()
    try:
        with p._remote_session(pihole):
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    check(len(calls) == 1, "_remote_session: still logs out when the sync body raises")
    calls.clear()
    with p._remote_session({"kind": "adguard", "url": "http://ag", "allow_self_signed": 0}) as sid:
        seen = sid
    check(seen is None and calls == [], "_remote_session: AdGuard Home has no session to open or close")
    p._pihole_sid = lambda target: None
    calls.clear()
    with p._remote_session(pihole):
        pass
    check(calls == [], "_remote_session: a Pi-hole with no password (no sid) has nothing to log out")
    p._http_call, p._pihole_sid = real_http, real_sid

    # ── 1.0.2: a failed remote fetch aborts the sync ─────────────────────────
    target = {
        "id": 4,
        "name": "pi",
        "kind": "adguard",
        "url": "http://ag",
        "enabled": 1,
        "previewed_at": "x",
        "domain": "lan",
    }
    p._get_db = lambda: FakeDB([target])
    p._desired_for_target = lambda t, identity=None: ({"a": "10.0.0.1"}, {"a": "lease"}, [])
    p._ledger_for_target = lambda tid: ({}, [])
    applied, recorded, alerted = [], [], []

    def broken_fetch(t, sid=None):
        raise p._SyncError("connection refused")

    p._fetch_remote = broken_fetch
    p._apply_add = lambda t, sid, name, ip: applied.append((name, ip))
    p._apply_remove = lambda t, sid, name, ip: applied.append((name, ip))
    p._record_sync_result = lambda tid, msg: recorded.append((tid, msg))
    p._maybe_alert = lambda t, msg: alerted.append(msg)
    p._sync_locked(4)
    check(applied == [], "_sync_locked: a failed fetch of the remote list makes NO per-record call")
    check(
        recorded == [(4, "connection refused")] and alerted == ["connection refused"],
        "_sync_locked: the failure is recorded and alerted once",
    )

    # ── 1.0.2: a per-target lock — two runs never overlap ────────────────────
    ran = []
    p._sync_locked = lambda tid: ran.append(tid)
    lock = p._lock_for(4)
    lock.acquire()
    p._sync_one_target(4)
    check(ran == [], "_sync_one_target: skips a run while the same target is already syncing")
    lock.release()
    p._sync_one_target(4)
    check(
        ran == [4] and not p._lock_for(4).locked(),
        "_sync_one_target: runs when the target is free and releases the lock after",
    )
    p._sync_one_target(5)
    check(ran == [4, 5], "_sync_one_target: a lock on one target never holds up another")

    # ── 1.0.2: who may do what to a target (the routes, restricted callers) ──
    p.flash = lambda msg, cat="message": flashed.append(msg)
    p.redirect = lambda where: "redirect"
    p.url_for = lambda *a, **k: "/"
    p.jsonify = lambda payload: payload
    p.Response = lambda body, status=200, **k: (body, status)
    flashed = []
    boom_db = lambda: (_ for _ in ()).throw(AssertionError("the database was touched"))  # noqa: E731
    p._touch_target = lambda tid: None
    row_b = {"id": 9, "subnet_ids": "[2]", "enabled": 0, "previewed_at": "x", "domain": "lan"}
    row_mixed = {"id": 9, "subnet_ids": "[1, 2]", "enabled": 0, "previewed_at": "x", "domain": "lan"}
    p._can = only_one

    p._load_target = lambda tid: row_b
    p._get_db = boom_db
    check(
        p.toggle_target(9) == "redirect" and "not found" in flashed[-1].lower(),
        "toggle: a target in subnets the caller has no access to reads as not found",
    )
    p._load_target = lambda tid: row_mixed
    check(
        p.toggle_target(9) == "redirect" and "cannot access" in flashed[-1],
        "toggle: a target that reaches an inaccessible subnet cannot be changed (all-known rule)",
    )
    check(
        p.preview_target(9) == ({"error": "this DNS server covers subnets you cannot access"}, 403),
        "preview: the same all-known rule, refused with 403 and no stamp",
    )
    p._load_target = lambda tid: row_b
    check(p.preview_target(9) == ({"error": "not found"}, 404), "preview: an invisible target is a 404")
    check(p.target_records(9) == ({"error": "not found"}, 404), "records: an invisible target is a 404")
    check(p.export_unbound(9) == ("DNS server not found.", 404), "export: an invisible target is a 404")
    p._load_target = lambda tid: {"id": 9, "subnet_ids": "[1]", "enabled": 0, "previewed_at": "x", "domain": "lan"}
    check(
        p.delete_target(9) == "redirect" and "every subnet" in flashed[-1],
        "delete: needs an account that can see every subnet, even for a target wholly in the caller's",
    )
    check(
        p.add_target() == "redirect" and "every subnet" in flashed[-1],
        "add: a subnet-restricted account cannot create a target",
    )

    fdb = FakeDB()
    p._get_db = lambda: fdb
    p._load_target = lambda tid: {"id": 9, "subnet_ids": "[1]", "enabled": 0, "previewed_at": "x", "domain": "lan"}
    check(
        p.toggle_target(9) == "redirect" and any(s[0] == "UPDATE" for s in fdb.statements),
        "toggle: a target wholly inside the caller's subnets is theirs to change",
    )
    p._can = everything
    fdb = FakeDB()
    p._get_db = lambda: fdb
    check(
        p.delete_target(9) == "redirect" and any(s[0] == "DELETE" for s in fdb.statements),
        "delete: an unrestricted admin removes it",
    )

    # ── 1.0.2: record views are filtered row by row (the list AND the export) ─
    rows = [
        {"name": "mine", "ip": "10.1.0.5", "source": "lease"},
        {"name": "theirs", "ip": "10.2.0.5", "source": "lease"},
        {"name": "nowhere", "ip": "172.16.0.5", "source": "lease"},
    ]
    p._ledger_for_target = lambda tid: ({r["name"]: r["ip"] for r in rows}, rows)
    p._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    p._can = only_one
    p._load_target = lambda tid: {"id": 9, "subnet_ids": "[1, 2]", "enabled": 1, "previewed_at": "x", "domain": "lan"}
    body, status = p.export_unbound(9)
    check(
        status == 200 and "mine.lan" in body and "theirs" not in body and "nowhere" not in body,
        "export: a restricted caller's export holds only their subnets' records",
    )
    check(
        [r["name"] for r in p._visible_records(9)] == ["mine"],
        "records: a record in no known subnet is not a restricted caller's",
    )
    p._can = everything
    check(
        [r["name"] for r in p._visible_records(9)] == ["mine", "theirs", "nowhere"],
        "records: an unrestricted caller sees every record",
    )
    body, status = p.export_unbound(9)
    check("theirs.lan" in body and "nowhere.lan" in body, "export: an unrestricted caller's export is the whole ledger")

    # ── 1.0.3: a database failure never reaches the page ─────────────────────
    def db_down(*a, **k):
        raise RuntimeError("Access denied for user 'jen'@'10.9.9.9' marker-q96")

    flashed.clear()
    p._can = everything
    p._accessible_subnets = lambda: {1: {}}
    p._get_db = db_down
    p.request = types.SimpleNamespace(
        form={
            "name": "x",
            "kind": "pihole",
            "url": "http://192.0.2.9",
            "domain": "lan",
            "sources": "leases",
            "scope_all": "on",
        },
        args={},
    )
    p.request.form = _Form(p.request.form)
    p.add_target()
    check(
        flashed and all("marker-q96" not in m and "10.9.9.9" not in m for m in flashed) and "Jen's log" in flashed[-1],
        f"add_target: a database failure shows a generic message and no exception text (got {flashed})",
    )

    # ── 1.0.4: _desired_for_target / _targets_touched_by_event tolerate a list ──
    _stub_jen_plugin_api()
    check(
        p._target_subnets({"subnet_ids": [1, 2]}) == [1, 2],
        "_target_subnets: an already-decoded list is accepted, not just a JSON string",
    )
    check(
        p._target_subnets({"subnet_ids": "not json"}) == [], "_target_subnets: malformed JSON is [] , not an exception"
    )
    p._leases_for_subnets = lambda ids: []
    p._reservations_for_subnets = lambda ids: []
    p._ipam_for_subnets = lambda ids: []
    # (1.2.1, converted) the sync side no longer takes a malformed scope for "no subnet": a JSON object is _ScopeInvalid, a list is read
    sc = load_plugin()  # an untouched copy: p._desired_for_target was replaced above
    _stub_jen_plugin_api()
    sc._leases_for_subnets = sc._reservations_for_subnets = sc._ipam_for_subnets = lambda ids: []
    sc._desired_for_target({"subnet_ids": "[1, 2]", "sources": "leases"})
    try:
        sc._desired_for_target({"subnet_ids": '{"a": 1}', "sources": "leases"})
        got = "returned"
    except sc._ScopeInvalid:
        got = "raised"
    check(
        got == "raised",
        f"_desired_for_target (converted in 1.2.1): a JSON object as the saved scope is _ScopeInvalid, a list is read (got {got})",
    )

    fdb = FakeDB(selects=[[{"id": 1, "subnet_ids": "[1, 2]"}, {"id": 2, "subnet_ids": "not json"}]])
    p._get_db = lambda: fdb
    touched = p._targets_touched_by_event({"subnet_id": 1})
    check(
        touched == [1],
        f"_targets_touched_by_event: a target with malformed subnet_ids is skipped, not an exception (got {touched})",
    )

    # ── 1.0.4: the index page counts records in ONE query, not one per target ─
    fdb = FakeDB(
        selects=[
            [
                {"target_id": 1, "ip": "10.1.0.5"},
                {"target_id": 1, "ip": "172.16.0.9"},
                {"target_id": 2, "ip": "10.2.0.6"},
            ]
        ]
    )
    p._get_db = lambda: fdb
    p._can = only_one
    p._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    counts = p._visible_record_counts([1, 2, 3], p._subnet_map())
    check(
        len(fdb.statements) == 1 and counts == {1: 1, 2: 0, 3: 0},
        f"_visible_record_counts: one query for every target, an out-of-subnet record not counted (got {len(fdb.statements)}, {counts})",
    )
    check(p._visible_record_counts([], {}) == {}, "_visible_record_counts: no targets, no query")

    # ── register(): actually runs end to end against a stub jen.plugin_api ──
    # (the real v1.0.1 bug: register_alert_type(PLUGIN_ID, "dns_sync_failed",
    # ...) didn't start with "dns-sync_" — PLUGIN_ID has a hyphen, the type_id
    # was all-underscore — and Jen's real register_alert_type raises on that
    # mismatch, so the plugin never loaded at all; caught here by enforcing
    # the same rule the stub's register_alert_type does)
    periodic_calls = _stub_jen_plugin_api()
    try:
        p.register(_FakeApp())
        registered = True
    except Exception as e:
        registered = False
        print(f"      register() raised: {e}")
    check(registered, "register(): runs end to end without raising against a real-rule stub")
    tick_calls = [c for c in periodic_calls if c[1] == "reconcile"]
    check(
        len(tick_calls) == 1 and tick_calls[0][3] == 15,
        f"register(): the reconcile tick is registered every 15 minutes (got {tick_calls})",
    )
    check(
        len(INVESTIGATION_CALLS) == 1
        and INVESTIGATION_CALLS[0][0] == ("dns-sync",)
        and INVESTIGATION_CALLS[0][1]["fn"] is p._investigate,
        "register(): exactly one investigation provider, the plugin's own",
    )

    # ── 1.1.0: the investigation provider ────────────────────────────────────
    ns = types.SimpleNamespace
    check(
        p.in_scope(1, [1], False) and not p.in_scope(2, [1], False) and not p.in_scope(None, [1], False),
        "in_scope: a restricted caller sees only its own subnets, and None is never allow",
    )
    check(p.in_scope(None, [], True), "in_scope: an unrestricted caller sees an unattributed address")
    subject = ns(
        hostname="Desk_PC.lan", ip="10.1.0.5", leases4=[{"ip": "10.1.0.5", "hostname": "desk-pc"}],
        reservations=[{"ip": "10.1.0.6", "hostname": "Other.example.com"}],
    )  # fmt: skip
    check(
        p.subject_names(subject) == ["desk-pc", "other"],
        f"subject_names: normalised the way a sync normalises, de-duplicated (got {p.subject_names(subject)})",
    )
    check(
        p.subject_addresses(subject) == ["10.1.0.5", "10.1.0.6"],
        "subject_addresses: the typed address, the leases and the reservations",
    )
    check(p.investigation_card([], ["a"], ["10.0.0.1"]) is None, "investigation_card: no record adds no card")
    good = {"name": "desk-pc", "ip": "10.1.0.5", "target_name": "pihole", "domain": "lan", "subnet_ids": "[1]"}
    card = p.investigation_card([good], ["desk-pc"], ["10.1.0.5"])
    check(
        card["status"] == "ok"
        and "1 record on pihole, all matching" in card["summary"]
        and card["rows"][0]["value"] == "desk-pc.lan -> 10.1.0.5 (matches the lease or reservation)",
        f"investigation_card: a matching record is an ok card (got {card})",
    )
    stale = dict(good, ip="10.1.0.99")
    card = p.investigation_card([good, stale], ["desk-pc"], ["10.1.0.5"])
    check(
        card["status"] == "warn"
        and card["summary"].startswith("1 of 2 records on pihole do not match")
        and "its address is not one this client holds" in card["rows"][1]["value"],
        f"investigation_card: a name pointing at an address the client does not hold is a warn card (got {card['summary']!r})",
    )
    renamed = dict(good, name="old-name")
    card = p.investigation_card([renamed], ["desk-pc"], ["10.1.0.5"])
    check(
        card["status"] == "warn" and "its name is not one this client has" in card["rows"][0]["value"],
        "investigation_card: an address carrying a name the client does not have is a warn card",
    )

    # the impure provider, end to end through the plugin's own query and filters
    p._subnet_map = lambda: {1: {"cidr": "10.1.0.0/24"}, 2: {"cidr": "10.2.0.0/24"}}
    fdb = FakeDB([[dict(good)]])
    p._get_db = lambda: fdb
    got = p._investigate(subject, [1], False)
    kind, sql, params = fdb.statements[0]
    check(
        got is not None and got["href"] == "/network/dns-sync" and got["status"] == "ok",
        f"_investigate: the card for a seeded client, linking to the plugin's own page (got {got})",
    )
    check(
        "r.name IN (%s,%s)" in sql
        and "r.ip IN (%s,%s)" in sql
        and params == ("desk-pc", "other", "10.1.0.5", "10.1.0.6"),
        f"_investigate: names and addresses are bound parameters of the one query (got {sql!r}, {params})",
    )
    p._get_db = lambda: FakeDB([[dict(good)]])
    check(
        p._investigate(subject, [2], False) is None,
        "_investigate: a target and a record in subnets the caller cannot see are dropped",
    )
    p._get_db = lambda: FakeDB([[dict(good, subnet_ids="[2]")]])
    check(
        p._investigate(subject, [1], False) is None,
        "_investigate: a record in the caller's subnet on a target scoped only to others' subnets is dropped",
    )
    p._get_db = lambda: FakeDB([[dict(good, ip="172.16.0.5", subnet_ids="[1]")]])
    check(
        p._investigate(subject, [1], False) is None and p._investigate(subject, [], True) is not None,
        "_investigate: an address in no Kea subnet is for an unrestricted caller only",
    )
    p._get_db = lambda: FakeDB([[]])
    check(p._investigate(subject, [1], False) is None, "_investigate: an unknown client gets None")
    fdb = FakeDB()
    p._get_db = lambda: fdb
    check(
        p._investigate(ns(hostname="", ip="", leases4=[], reservations=[]), None, True) is None
        and fdb.statements == [],
        "_investigate: a subject with no name and no address runs no query",
    )

    # ── 1.2.0: the Kea reads go through Jen (plugin_api.leases4_of_subnet / reservations4), never Kea's tables ──
    q = load_plugin()
    _stub_jen_plugin_api()
    src = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    check(
        not any(w in src for w in ("lease4", "FROM hosts", "get_kea_db", "ACTIVE_LEASE4")),
        "plugin source: no `lease4`, `FROM hosts`, `get_kea_db` or `ACTIVE_LEASE4` (Kea is read through Jen only)",
    )

    asked = []

    def fake_leases(sid):
        asked.append(sid)
        return {
            1: [
                {"ip": "10.0.0.5", "hostname": "nas", "mac_hex": "AABBCCDDEEFF", "subnet_id": 1},
                {"ip": "10.0.0.6", "hostname": "", "mac_hex": "", "subnet_id": 1},
            ],
            2: [{"ip": "10.0.1.7", "hostname": "cam", "mac_hex": "", "subnet_id": 2}],
        }.get(sid, [])

    q._leases4_of_subnet = fake_leases
    rows = q._leases_for_subnets([1, 2])
    check(asked == [1, 2], f"_leases_for_subnets: one call per subnet id (got {asked})")
    check(
        rows
        == [
            {"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1, "mac": "AABBCCDDEEFF"},
            {"ip": "10.0.1.7", "hostname": "cam", "subnet_id": 2, "mac": ""},
        ],
        f"_leases_for_subnets: a lease with a hostname is kept, one without is dropped, rows carry ip/hostname/subnet_id and (1.3.1) its MAC (got {rows})",
    )
    check(q._leases_for_subnets([]) == [] and asked == [1, 2], "_leases_for_subnets: no subnets asks nothing")

    def boom(*a):
        raise RuntimeError("kea away")

    q._leases4_of_subnet = lambda sid: boom() if sid == 2 else fake_leases(sid)
    try:
        got = q._leases_for_subnets([1, 2])
    except q._SourceFailed:
        got = "raised"
    check(
        got == "raised",
        f"_leases_for_subnets: a raise from any call is the whole source failing: _SourceFailed, never [] (got {got})",
    )

    reservation_rows = [
        {"ip": "10.0.0.20", "hostname": "printer", "ident_hex": "AA", "ident_type": 0, "subnet_id": 1},
        {"ip": "", "hostname": "noaddr", "ident_hex": "BB", "ident_type": 0, "subnet_id": 1},
        {"ip": "10.0.0.21", "hostname": "", "ident_hex": "CC", "ident_type": 0, "subnet_id": 1},
        {"ip": "10.0.9.22", "hostname": "elsewhere", "ident_hex": "DD", "ident_type": 0, "subnet_id": 9},
        {"ip": "10.0.0.23", "hostname": "global", "ident_hex": "EE", "ident_type": 0, "subnet_id": None},
        {"ip": "10.0.1.24", "hostname": "tv", "ident_hex": "FF", "ident_type": 1, "subnet_id": 2},
    ]
    q._reservations4 = lambda: [dict(r) for r in reservation_rows]
    rows = q._reservations_for_subnets([1, "2"])
    check(
        rows
        == [
            {"ip": "10.0.0.20", "hostname": "printer", "subnet_id": 1, "mac": "AA"},
            {"ip": "10.0.1.24", "hostname": "tv", "subnet_id": 2, "mac": ""},
        ],
        f"_reservations_for_subnets: dropped: no address, no hostname, a subnet not asked for, a global one; kept the rest; the MAC only of a hardware-address reservation (got {rows})",
    )
    check(q._reservations_for_subnets([]) == [], "_reservations_for_subnets: no subnets gives []")
    q._reservations4 = boom
    try:
        got = q._reservations_for_subnets([1])
    except q._SourceFailed:
        got = "raised"
    check(got == "raised", f"_reservations_for_subnets: a raising wrapper is _SourceFailed, never [] (got {got})")
    # (1.3.1, R4) the two halves of one server decide a name together: two clients send `nas`, only one of them has an AAAA
    w = load_plugin()
    w._leases4_of_subnet = lambda sid: [
        {"ip": "10.0.0.5", "hostname": "nas", "mac_hex": "BB0000000002", "subnet_id": 1},
        {"ip": "10.0.0.9", "hostname": "nas", "mac_hex": "AA0000000001", "subnet_id": 1},
    ]
    w._reservations4 = list
    w._subnet6_map = lambda: {1: {"paired_subnet4_id": 1}}
    w._reservations6 = list
    six = {"mac_hex": "", "duid_hex": "DD01"}
    w._leases6 = lambda: [
        {
            "address": "2001:db8::9",
            "lease_type": "IA_NA",
            "hostname": "nas",
            "subnet_id": 1,
            "prefix_len": 128,
            "iaid": 1,
            **six,
        }
    ]
    target6 = {"id": 4, "subnet_ids": "[1]", "sources": "leases", "domain": "lan", "publish_ipv6": 1}
    identity = {}
    desired4, _src4, _sk4 = w._desired_for_target(target6, identity)
    desired6, _src6, skipped6 = w._desired6_for_target(target6, identity)
    check(
        desired4 == {"nas": "10.0.0.5", "nas-2": "10.0.0.9"}
        and desired6 == {}
        and len(skipped6) == 1
        and "more than one client" in skipped6[0][2],
        f"_desired6_for_target (1.3.1): an AAAA that cannot be matched to either client of a shared name is skipped with the reason (got {desired6}, {skipped6})",
    )
    w._leases6 = lambda: [
        {
            "address": "2001:db8::9",
            "lease_type": "IA_NA",
            "hostname": "nas",
            "subnet_id": 1,
            "prefix_len": 128,
            "iaid": 1,
            "duid_hex": "DD01",
            "mac_hex": "AA0000000001",
        }
    ]
    desired6, src6, skipped6 = w._desired6_for_target(target6)  # no identity given: read here
    check(
        desired6 == {"nas-2": "2001:db8::9"} and src6 == {"nas-2": "lease"} and skipped6 == [],
        f"_desired6_for_target (1.3.1): an AAAA whose captured MAC is the A's takes that A's name, nas-2 (got {desired6}, {skipped6})",
    )
    # the planner removes every record of Jen's that is not desired: a source that could not be read plans NOTHING
    q._ledger_for_target = lambda target_id: ({"printer.lan": "10.0.0.20"}, [])
    q._fetch_remote = lambda target, sid: {("printer.lan", "10.0.0.20")}
    row = {"id": 4, "subnet_ids": "[1]", "sources": "reservations", "domain": "lan"}
    plan, desired, _s, ledger, _sk, why = q._plan_for_target(row)
    check(
        plan == {"add": [], "update": [], "remove": [], "present": []}
        and desired == {}
        and why == q.source_failed_text("reservations"),
        f"_plan_for_target: reservations that could not be read plan nothing, above all no remove, and say so (got {plan}, {why!r})",
    )
    row["sources"] = "ipam"
    q._ipam_for_subnets = lambda subnet_ids: []
    why = q._plan_for_target(row)[5]
    check(
        why != q.source_failed_text("reservations"),
        f"_plan_for_target: a source the server does not use is not read (got {why!r})",
    )

    # ── 1.1.2: the failure alert has no subnet, so it is sent scoped=True: a channel limited to some subnets never receives it ──
    r = load_plugin()  # an untouched copy: p._maybe_alert was replaced by a recorder above
    _stub_jen_plugin_api()  # after the load: load_plugin() installs its own early jen.plugin_api stub
    sent_alerts = []
    sys.modules["jen.plugin_api"].send_alert = lambda alert_type, **kw: sent_alerts.append((alert_type, kw))
    stamps = FakeDB()
    r._get_db = lambda: stamps
    r._maybe_alert(
        {"id": 4, "name": "pihole", "kind": "pihole", "last_alert_at": None},
        "could not add nas.lan 10.0.0.5 (hostnames of any subnet)",
    )
    check(
        len(sent_alerts) == 1
        and sent_alerts[0][0] == "dns-sync_failed"
        and sent_alerts[0][1]["subnet_id"] is None
        and sent_alerts[0][1].get("scoped") is True,
        f"_maybe_alert: the alert with no subnet is sent with scoped=True (got {sent_alerts})",
    )
    check(
        any("last_alert_at" in s[1] for s in stamps.statements),
        "_maybe_alert: the cooldown stamp is still written when the alert is sent",
    )
    sent_alerts.clear()
    r._maybe_alert(
        {
            "id": 4,
            "name": "pihole",
            "kind": "pihole",
            "last_alert_at": r.datetime.now(r.timezone.utc).replace(tzinfo=None),
        },
        "x",
    )
    check(sent_alerts == [], "_maybe_alert: inside the cooldown nothing is sent, scoped or not")

    # ── 1.1.3: a target URL never carries user:pass@ - refused on save, never printed ──
    t = load_plugin()
    for with_userinfo in (
        "http://admin:s3cret@pi.hole",
        "https://admin@pi.hole:8443/admin",
        "http://a:b@[::1]:80/x",
        "http://pi.hole@evil.example",
    ):
        check(t.url_has_userinfo(with_userinfo) is True, f"url_has_userinfo: {with_userinfo!r} carries userinfo")
    for clean in (
        "http://pi.hole",
        "https://pi.hole:8443/admin",
        "http://[::1]:80/",
        "http://pi.hole/a@b",
        "http://pi.hole/?q=a@b",
    ):
        check(
            t.url_has_userinfo(clean) is False, f"url_has_userinfo: {clean!r} does not (an @ after the host is a path)"
        )
        check(t.display_url(clean) == clean, f"display_url: {clean!r} is shown unchanged")
    check(
        t.display_url("http://admin:s3cret@pi.hole:8080/admin?x=1") == "http://pi.hole:8080/admin?x=1",
        "display_url: userinfo is removed, host/port/path/query kept",
    )
    check(
        t.display_url("https://a@b@pi.hole") == "https://pi.hole",
        "display_url: everything up to the LAST @ in the authority is userinfo",
    )
    check(t.display_url(None) == "" or t.display_url(None) is None, "display_url: a missing URL does not raise")

    saved = []
    t._can = everything
    t._accessible_subnets = lambda: {1: {}}
    t._get_db = lambda: (_ for _ in ()).throw(AssertionError("the database was touched"))
    t.flash = lambda msg, cat="message": saved.append(msg)
    t.redirect = lambda where: "redirect"
    t.url_for = lambda *a, **k: "/"
    t.request = types.SimpleNamespace(
        form=_Form(
            {
                "name": "x",
                "kind": "pihole",
                "url": "http://admin:s3cret@pi.hole",
                "domain": "lan",
                "sources": "leases",
                "scope_all": "on",
            }
        ),
        args={},
    )
    check(t.add_target() == "redirect", "add_target: a URL with userinfo is refused (redirect, nothing saved)")
    check(
        len(saved) == 1
        and "password field" in saved[0]
        and all(secret not in saved[0] for secret in ("s3cret", "admin", "pi.hole", "http")),
        f"add_target: the refusal tells the person where the credential goes and echoes neither URL nor password (got {saved})",
    )
    t._target_rows = lambda: [
        {
            "id": 1,
            "name": "a",
            "kind": "pihole",
            "url": "http://admin:s3cret@pi.hole",
            "subnet_ids": "[1]",
            "sources": "leases",
        },
        {
            "id": 2,
            "name": "b",
            "kind": "adguard",
            "url": "http://ag.lan:3000",
            "subnet_ids": "[1]",
            "sources": "leases",
        },
    ]
    t._subnet_map = lambda: {1: {"name": "lan", "cidr": "10.0.0.0/24"}}
    t._visible_record_counts = lambda ids, smap: dict.fromkeys(ids, 0)
    t.render_template = lambda name, **kw: kw
    page = t.index()
    check(
        [r["url"] for r in page["rows"]] == ["http://pi.hole", "http://ag.lan:3000"],
        f"index: a stored URL with userinfo is shown without it (got {[r['url'] for r in page['rows']]})",
    )

    # ── 1.1.3: a database failure in a loader helper is an answer, not a 500 ──
    class _Boom(Exception):
        pass

    def boom_db():
        raise _Boom("Access denied for user 'jen'@'10.9.9.9' marker-q174")

    import logging

    class _Capture(logging.Handler):
        def __init__(self):
            super().__init__()
            self.lines = []

        def emit(self, record):
            self.lines.append(record.getMessage())

    capture = _Capture()
    t.logger.addHandler(capture)
    t._get_db = boom_db
    check(t._load_target(9) is None, "_load_target: a database failure reads as 'no such target', not a raised error")
    check(t._ledger_for_target(9) is None, "_ledger_for_target: a database failure is None, never an empty ledger")
    check(
        capture.lines
        and all("marker-q174" not in m and "10.9.9.9" not in m for m in capture.lines)
        and any("_Boom" in m for m in capture.lines),
        f"the loaders log the failure by class name only (got {capture.lines})",
    )
    t.logger.removeHandler(capture)
    nothing, _d, _s, ledger, _sk, why = t._plan_for_target({"id": 9, "subnet_ids": "[]", "sources": ""})
    check(
        nothing == {"add": [], "update": [], "remove": [], "present": []}
        and ledger == {}
        and "ledger could not be read" in why,
        "_plan_for_target: an unreadable ledger plans nothing and says so (a sync stops on it; Preview shows it)",
    )
    t.jsonify = lambda payload: payload
    t.Response = lambda body, status=200, **k: (body, status)
    t._load_target = lambda tid: {"id": 9, "subnet_ids": "[1]", "enabled": 1, "previewed_at": "x", "domain": "lan"}
    t._ledger_for_target = lambda tid: None
    check(
        t.target_records(9) == ({"error": "the records could not be read"}, 503),
        "records: an unreadable ledger is a 503, not a list that claims there are none",
    )
    check(
        t.export_unbound(9) == ("The records could not be read.", 503),
        "export: an unreadable ledger is a 503, not an empty export",
    )
    t2 = load_plugin()  # an untouched copy: `t` shadowed its real _load_target above
    saved.clear()
    t2._can = everything
    t2.flash = lambda msg, cat="message": saved.append(msg)
    t2.redirect = lambda where: "redirect"
    t2.url_for = lambda *a, **k: "/"
    t2._get_db = boom_db
    check(
        t2.toggle_target(9) == "redirect" and saved == ["DNS server not found."],
        f"toggle: a database failure while loading the target answers the plain not-found, no exception text (got {saved})",
    )
    check(t2.delete_target(9) == "redirect" and saved[-1] == "DNS server not found.", "delete: likewise")

    # ── 1.1.5 (BF10, BF5): Preview says which record goes, and which record on the server is switched off ────────────
    d = load_plugin()
    d._http_call = lambda method, url, **kw: (
        200,
        [
            {"domain": "nas.lan", "answer": "10.0.0.5", "enabled": False},
            {"domain": "tv.lan", "answer": "10.0.0.6", "enabled": True},
            {"domain": "old.lan", "answer": "10.0.0.7"},
        ],
    )
    listed = d._adguard_fetch_remote({"url": "http://ag", "domain": "lan", "allow_self_signed": 0, "credential": ""})
    check(
        listed == {("nas", "10.0.0.5"), ("tv", "10.0.0.6"), ("old", "10.0.0.7")}
        and listed.disabled == {("nas", "10.0.0.5")},
        f"_adguard_fetch_remote (BF10): a rewrite switched off is still a pair on the server, and is marked (got {listed.disabled})",
    )
    held = d.plan_sync({"nas": "10.0.0.5"}, {}, listed)
    check(
        held == {"add": [], "update": [], "remove": [], "present": [("nas", "10.0.0.5")]},
        f"plan_sync (BF10): nothing is added beside a record that is switched off (got {held})",
    )
    target_row = {"id": 4, "url": "http://ag", "domain": "lan", "kind": "adguard", "allow_self_signed": 0}
    d._desired_for_target = lambda target, identity=None: (
        {"nas": "10.0.0.5", "tv": "10.0.0.9"},
        {"nas": "leases", "tv": "leases"},
        [],
    )
    d._ledger_for_target = lambda target_id: ({"tv": "10.0.0.6", "gone": "10.0.0.8"}, [])
    d._fetch_remote = lambda target, sid: listed
    plan = d._plan_for_target(target_row, None)[0]
    check(
        plan["disabled"] == [("nas", "10.0.0.5")] and plan["present"] == [("nas", "10.0.0.5")],
        f"_plan_for_target (BF10): the plan names the pair left alone that is switched off (got {plan})",
    )

    class _Session:
        def __enter__(self):
            return None

        def __exit__(self, *a):
            return False

    d.jsonify = lambda payload: payload
    d.current_user.role = "admin"
    d._reachable_target = lambda target_id: target_row
    d._target_subnets = lambda target: []
    d.target_manageable = lambda subnets, can: True
    d._remote_session = lambda target: _Session()
    d._get_db = lambda: FakeDB()
    shown = d.preview_target(4)
    check(
        shown["disabled"] == [("nas", "10.0.0.5")] and shown["present"] == [],
        f"preview (BF10): a record switched off on the server is listed on its own, not as already there (got {shown})",
    )
    check(
        sorted(shown["removals"]) == [["gone", "10.0.0.8"]] and shown["remove"] == ["gone"],
        f"preview (BF5): each removal carries the address of Jen's own record that goes (got {shown['removals']})",
    )
    dns_page = pathlib.Path(ROOT, "templates", "dns_sync", "index.html").read_text(encoding="utf-8")
    check(
        "section('Remove', d.removals || d.remove" in dns_page
        and "On the server but switched off there, left alone" in dns_page,
        "index.html: Preview prints the address beside each removal and lists switched-off records on their own",
    )
    import re as _re2

    toggle_form = _re2.search(r"<form[^>]*toggle_ipv6.*?</form>", dns_page, _re2.S)
    check(
        toggle_form is not None
        and '<input type="hidden" name="publish_ipv6" value="{{ 0 if r.publish_ipv6 else 1 }}">'
        in toggle_form.group(0),
        "index.html (1.3.1, R8): the AAAA switch's form posts the state its button was drawn to produce",
    )
    aaaa_cell = _re2.search(r'<td data-m="(\w+)"[^>]*>[^<]*\{% if r\.publish_ipv6 %\}, AAAA', dns_page)
    check(
        aaaa_cell is not None and aaaa_cell.group(1) == "third",
        "index.html (1.3.1, DD): the cell that says AAAA is one the phone card keeps (data-m third), not one it hides",
    )

    # ── 1.1.6 (V52): what DNS Sync writes to is a DNS server in every sentence a person reads ────────────────────────
    import ast as _ast
    import re as _re

    plugin_src = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    tree = _ast.parse(plugin_src)
    spoken = []  # every string a person is shown: a flash, a JSON error, a plain-text answer, an audit detail, the alert
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Call):
            continue
        fn = node.func.id if isinstance(node.func, _ast.Name) else getattr(node.func, "attr", "")
        if fn in ("flash", "jsonify", "Response", "_audit", "register_alert_type"):
            parts = list(node.args) + [k.value for k in node.keywords]
            if fn == "_audit":
                parts = parts[2:]  # the action name and the object stay as they were
            for part in parts:
                spoken.extend(
                    c.value for c in _ast.walk(part) if isinstance(c, _ast.Constant) and isinstance(c.value, str)
                )
    said_target = [s for s in spoken if "target" in s.lower()]
    check(
        len(spoken) > 20 and not said_target,
        f"plugin.py: no flash, JSON error, plain-text answer, audit detail or alert text says target (got {said_target})",
    )
    check(
        '_audit("DNSSYNC_ADD_TARGET", name,' in plugin_src
        and '_audit("DNSSYNC_DELETE_TARGET", str(target_id), "DNS server removed")' in plugin_src
        and '@bp.route("/targets/add", methods=["POST"])' in plugin_src
        and "FROM ds_targets" in plugin_src,
        "plugin.py: the audit action names, the route paths and the table name are the ones they were",
    )
    words = _re.sub(r"<script\b.*?</script>|\{#.*?#\}|\{%.*?%\}|\{\{.*?\}\}", " ", dns_page, flags=_re.S)
    words = _re.sub(r"<[^>]+>", " ", words)
    script = "".join(_re.findall(r"<script\b[^>]*>(.*?)</script>", dns_page, _re.S))
    # the script's own two uses of the word are code, not sentences: the click event's target and the route path
    script = script.replace("e.target === this", "").replace("'/network/dns-sync/targets/'", "")
    said = _re.findall(r"[^\n]*target[^\n]*", script, _re.I)
    check(
        "target" not in words.lower() and not said,
        f"index.html: no heading, label, button or script sentence says target (got {said})",
    )
    check(
        dns_page.count("Add DNS Server") == 4
        and "<th>DNS server</th>" in dns_page
        and "This DNS server can now be enabled." in dns_page
        and "'No records for this DNS server yet.'" in dns_page,
        "index.html: the header button, the first step, the dialog and its submit say Add DNS Server; the column is DNS server",
    )
    quiet = []
    w = load_plugin()  # an untouched copy, with only the loader, the flash and the redirect stood in
    w._can = lambda sid: True
    w.flash = lambda msg, cat="message": quiet.append(msg)
    w.redirect = lambda where: "redirect"
    w.url_for = lambda *a, **k: "/"
    w._load_target = lambda tid: {"id": 9, "subnet_ids": "[1]", "enabled": 0, "previewed_at": None, "domain": "lan"}
    w._get_db = lambda: (_ for _ in ()).throw(AssertionError("the database was touched"))
    check(
        w.toggle_target(9) == "redirect" and quiet == ["Run Preview before enabling a DNS server for the first time."],
        f"toggle: a DNS server that was never previewed is refused, in the words the first-run card uses (got {quiet})",
    )

    # ── 1.1.6 (V52, addition 11): a page with no DNS server shows the first steps, not an empty table ────────────────
    first = dns_page.find("{% if not rows %}\n{# v1.1.6")
    other = dns_page.find('{% else %}\n<div class="card ds-card-flush">')
    block = dns_page[first:other]
    steps = _re.findall(r"<li>(.*?)</li>", block, _re.S)
    step_count = len(steps)
    steps += [""] * 3  # a page with fewer steps fails the checks below one by one; it does not stop the run
    check(
        0 < first < other and '<div class="card first-run">' in block and "<h3>Getting started</h3>" in block,
        "index.html: with no DNS server the page shows one first-run card headed Getting started",
    )
    check(
        step_count == 3
        and 'class="btn btn-sm btn-primary ds-add-open">{{ icon("plus") }} Add DNS Server</button>' in steps[0]
        and "{% if can_create %}" in steps[0],
        f"index.html: the card has three steps and the first carries the Add DNS Server button, for who may add one (got {step_count})",
    )
    check(
        "Jen refuses to enable a DNS server that was never previewed" in steps[1]
        and "about 10 seconds after" in steps[1]
        and "every 15 minutes" in steps[1]
        and w._DEBOUNCE_DELAY_S == 10
        and 'register_periodic(PLUGIN_ID, "reconcile", _reconcile_tick, 15)' in plugin_src
        and 'if not row["enabled"] and not row["previewed_at"]:' in plugin_src,
        "index.html: the second step's refusal, 10 seconds and 15 minutes are the route's rule, the debounce and the reconcile",
    )
    check(
        '<a href="/settings/alerts">Settings - Alerts</a>' in steps[2]
        and '"DNS Sync: sync failed"' in steps[2]
        and 'label="DNS Sync: sync failed"' in plugin_src
        and "scoped=True" in plugin_src,
        "index.html: the third step links Settings - Alerts and names the alert by the label register() gives it",
    )
    check(
        dns_page.find('<table id="ds-table"') > other
        and "No targets yet" not in dns_page
        and dns_page.count("{% if not rows %}") == 2,
        "index.html: the table is drawn only when there is a DNS server (no empty-table row)",
    )
    check(
        "document.querySelectorAll('.ds-add-open')" in dns_page
        and 'id="ds-add-btn" class="btn btn-primary ds-add-open"' in dns_page
        and "getElementById('ds-add-btn')" not in dns_page,
        "index.html: the header's Add DNS Server button and the first step's open the same dialog",
    )
    check(
        '<div class="ds-head-text">' in dns_page and ".ds-head-text{flex:1 1 300px;min-width:0}" in dns_page,
        "index.html: the header's words shrink before the button wraps, so the button stays at the right on a tablet",
    )
    labels = []
    for body in _re.findall(r"<button\b[^>]*>(.*?)</button>", dns_page, _re.S):
        text = _re.sub(r"\{\{.*?\}\}|\{%.*?%\}|<[^>]+>", " ", body, flags=_re.S)
        labels.extend(w for w in text.split() if w[:1].isalpha())
    check(
        labels and all(w[:1].isupper() for w in labels),
        f"index.html: every button's words are Title Case (got {sorted(set(labels))})",
    )
    check(
        _re.search(r"\sstyle\s*=", dns_page) is None
        and dns_page.count("<script") == dns_page.count('<script nonce="{{ csp_nonce }}">'),
        "index.html: the new markup carries no inline style and every script tag has its nonce",
    )

    # ══ 1.2.1: a redirect is never followed, and a source or a scope that could not be read stops the sync ══════════════
    import http.server as _hs
    import threading as _th

    class _Rec:
        """A REAL local HTTP server on 127.0.0.1, port 0, in a daemon thread. Every request is recorded; it answers `code`
        (with a Location when `location` is set) and a small JSON body."""

        def __init__(self, code=200, location=None):
            self.code, self.location, self.seen = code, location, []
            outer = self

            class H(_hs.BaseHTTPRequestHandler):
                def _do(self):
                    n = int(self.headers.get("Content-Length") or 0)
                    if n:
                        self.rfile.read(n)
                    outer.seen.append((self.command, self.path, dict(self.headers.items())))
                    body = b'{"ok": true}'
                    self.send_response(outer.code)
                    if outer.location:
                        self.send_header("Location", outer.location)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                do_GET = do_POST = do_PUT = do_DELETE = _do

                def log_message(self, *a):
                    pass

            self.httpd = _hs.ThreadingHTTPServer(("127.0.0.1", 0), H)
            self.port = self.httpd.server_address[1]
            self.thread = _th.Thread(target=self.httpd.serve_forever, daemon=True)
            self.thread.start()

        def stop(self):
            self.httpd.shutdown()
            self.httpd.server_close()

    rd = load_plugin()  # an untouched copy: nothing of the plugin is replaced on it
    _stub_jen_plugin_api()
    secret_headers = (
        {"Authorization": "Basic U1lOVEhFVElDX1RFU1RfU0VDUkVU"},  # AdGuard Home's shape
        {"X-FTL-SID": "SYNTHETIC_TEST_SECRET"},  # Pi-hole's shape
    )
    a_srv, b_srv = _Rec(200), _Rec(200)
    try:
        for hdrs in secret_headers:
            status, parsed = rd._http_call("GET", f"http://127.0.0.1:{a_srv.port}/x", headers=hdrs)
            name = next(iter(hdrs))
            check(
                status == 200
                and parsed == {"ok": True}
                and {k.lower(): v for k, v in a_srv.seen[-1][2].items()}.get(name.lower()) == hdrs[name],
                f"_http_call: a direct 200 still works and the server saw {name}",
            )
        for code in (301, 302, 303, 307, 308):
            for host in ("127.0.0.1", "localhost"):
                outcomes = []
                a_srv.code = code
                a_srv.location = f"http://{host}:{b_srv.port}/landed"
                a_before = len(a_srv.seen)
                for method in ("GET", "POST"):
                    for hdrs in secret_headers:
                        try:
                            rd._http_call(
                                method,
                                f"http://127.0.0.1:{a_srv.port}/x",
                                headers=hdrs,
                                body={"k": "v"} if method == "POST" else None,
                            )
                            outcomes.append("returned")
                        except rd._SyncError as e:
                            leaked = str(b_srv.port) in str(e) or "landed" in str(e)
                            outcomes.append("leaks Location" if leaked else "raised")
                check(
                    outcomes == ["raised"] * 4 and not b_srv.seen and len(a_srv.seen) - a_before == 4,
                    f"_http_call: a {code} to {host} is a _SyncError for GET and POST with either credential header, "
                    f"the other server got {len(b_srv.seen)} requests, and the message carries no Location (got {outcomes})",
                )
        # the real callers, against a server that redirects
        for code in (301, 302, 303, 307, 308):
            a_srv.code, a_srv.location = code, f"http://127.0.0.1:{b_srv.port}/landed"
            ag = {"url": f"http://127.0.0.1:{a_srv.port}", "domain": "lan", "allow_self_signed": 0, "credential": ""}
            ph = dict(ag, kind="pihole")
            calls = {
                "_adguard_fetch_remote": lambda ag=ag: rd._adguard_fetch_remote(ag),
                "_adguard_apply": lambda ag=ag: rd._adguard_apply(ag, "add", "10.0.0.5", "nas"),
                "_pihole_fetch_remote": lambda ph=ph: rd._pihole_fetch_remote(ph, "SYNTHETIC_TEST_SECRET"),
                "_pihole_apply": lambda ph=ph: rd._pihole_apply(ph, "SYNTHETIC_TEST_SECRET", "PUT", "10.0.0.5", "nas"),
                "_pihole_sid (sign-in)": lambda ph=ph: rd._pihole_sid(ph),
            }
            got = {}
            for label, fn in calls.items():
                try:
                    fn()
                    got[label] = "returned"
                except rd._SyncError:
                    got[label] = "raised"
                except Exception as e:  # the old code follows the redirect and then chokes on what it lands on
                    got[label] = f"crashed ({type(e).__name__})"
            check(
                set(got.values()) == {"raised"} and not b_srv.seen,
                f"a {code} answered to each of the five real calls is a _SyncError and the other server got nothing (got {got})",
            )
        # the sign-out of a Pi-hole session: a redirect there is logged and ends it, no second request
        a_srv.code = 302
        before = len(a_srv.seen)
        rd._pihole_logout({"url": f"http://127.0.0.1:{a_srv.port}", "allow_self_signed": 0}, "SYNTHETIC_TEST_SECRET")
        check(
            len(a_srv.seen) - before == 1 and not b_srv.seen,
            "_pihole_logout: a redirect at sign-out is one request, swallowed as before, and nothing reaches the other server",
        )
    finally:
        a_srv.stop()
        b_srv.stop()

    # ── a source or a scope that could not be read: the nothing-plan, and a sync that does nothing ──────────────────────
    class FailDB:
        def __init__(self, exc):
            self.exc, self.statements = exc, []

        def cursor(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def execute(self, sql, params=()):
            self.statements.append(sql)
            raise self.exc

        def close(self):
            pass

        def commit(self):
            pass

    class _PermErr(Exception):
        pass

    class _GoneErr(Exception):
        pass

    class _NoTable(Exception):
        pass

    class _NoTableErrno(Exception):
        errno = 1146

    NOTHING = {"add": [], "update": [], "remove": [], "present": []}

    def planner_copy(ledger):
        w = load_plugin()
        _stub_jen_plugin_api()
        w.touched = {"ledger": 0, "fetch": 0}

        def ledger_read(target_id):
            w.touched["ledger"] += 1
            return dict(ledger), []

        def fetch(target, sid=None):
            w.touched["fetch"] += 1
            return {(n, ip) for n, ip in ledger.items()}

        w._ledger_for_target, w._fetch_remote = ledger_read, fetch
        w._leases4_of_subnet = lambda sid: []
        w._reservations4 = list
        return w

    def sync_events(w, target, later_db):
        """Run `_sync_locked` for `target`: the first `_get_db` loads the row, every later one is `later_db()`."""
        events = {"add": [], "remove": [], "ledger_write": [], "result": [], "alert": [], "db_calls": 0}
        loader = FakeDB(selects=[dict(target, enabled=1, previewed_at=datetime(2026, 12, 6))])

        def get_db():
            events["db_calls"] += 1
            if events["db_calls"] == 1:
                return loader
            return later_db()

        class _NoSession:
            def __enter__(self):
                return None

            def __exit__(self, *a):
                return False

        w._get_db = get_db
        w._remote_session = lambda t: _NoSession()
        w._apply_add = lambda t, sid, name, ip: events["add"].append(name)
        w._apply_remove = lambda t, sid, name, ip: events["remove"].append(name)
        w._update_ledger = lambda tid, ups, rems, *more: events["ledger_write"].append((ups, rems))
        w._record_sync_result = lambda tid, err: events["result"].append(err)
        w._maybe_alert = lambda t, err: events["alert"].append(err)
        w._sync_locked(target["id"])
        return events

    ledger_one = {"nas": "10.0.0.5"}
    ipam_row = {"id": 4, "name": "dns", "kind": "adguard", "subnet_ids": "[1]", "sources": "ipam", "domain": "lan"}
    for label, make_db in (
        ("a permission error on the query", lambda: FailDB(_PermErr(1142, "SELECT command denied"))),
        ("a lost connection on the query", lambda: FailDB(_GoneErr(2013, "Lost connection to MySQL server"))),
        ("_get_db itself failing", None),
    ):
        w = planner_copy(ledger_one)

        def later(make_db=make_db):
            if make_db is None:
                raise _GoneErr(2003, "cannot connect")
            return make_db()

        w._get_db = later
        plan, desired, _s, led, _sk, why = w._plan_for_target(dict(ipam_row))
        check(
            plan == NOTHING and desired == {} and led == {} and why == w.source_failed_text("ipam"),
            f"_plan_for_target, ipam source: {label} plans nothing and says so (got {plan}, {why!r})",
        )
        check(
            w.touched == {"ledger": 0, "fetch": 0},
            f"_plan_for_target, ipam source: {label} reads no ledger and fetches nothing from the DNS server (got {w.touched})",
        )
        w = planner_copy(ledger_one)
        fdb = []

        def later2(make_db=make_db, fdb=fdb):
            if make_db is None:
                raise _GoneErr(2003, "cannot connect")
            fdb.append(make_db())
            return fdb[-1]

        ev = sync_events(w, dict(ipam_row), later2)
        statements = [s for d_ in fdb for s in d_.statements]
        check(
            ev["add"] == []
            and ev["remove"] == []
            and ev["ledger_write"] == []
            and ev["result"] == [w.source_failed_text("ipam")]
            and ev["alert"] == [w.source_failed_text("ipam")]
            and not any("ds_records" in s for s in statements)
            and w.touched == {"ledger": 0, "fetch": 0},
            f"_sync_locked, ipam source: {label} removes and adds nothing, writes no ledger statement, records the failure and alerts (got {ev})",
        )
    # IPAM Lite not installed: error 1146 (as args[0], or as .errno) is an empty source and a normal plan
    for label, exc in (("args[0]", _NoTable(1146, "Table doesn't exist")), ("errno", _NoTableErrno("no such table"))):
        w = planner_copy({"old": "10.0.0.9"})
        w._get_db = lambda exc=exc: FailDB(exc)
        check(w._ipam_for_subnets([1]) == [], f"_ipam_for_subnets: error 1146 ({label}) is IPAM Lite not installed: []")
        plan, _d, _s, _l, _sk, why = w._plan_for_target(dict(ipam_row))
        check(
            why is None and plan["remove"] == ["old"] and w.touched["ledger"] == 1,
            f"_plan_for_target, ipam source: table missing ({label}) gives a normal plan (got {plan}, {why!r})",
        )
    check(
        w._is_missing_table(_NoTable(1146, "x"))
        and w._is_missing_table(_NoTableErrno())
        and not w._is_missing_table(_PermErr(1142, "x"))
        and not w._is_missing_table(Exception()),
        "_is_missing_table: 1146 by args[0] or by errno, nothing else",
    )
    # a target whose sources do not include ipam never touches ipam_static_entries
    w = planner_copy({})
    asked_db = []
    w._get_db = lambda: asked_db.append(1) or FailDB(AssertionError("ipam_static_entries was queried"))
    plan, _d, _s, _l, _sk, why = w._plan_for_target(dict(ipam_row, sources="leases,reservations"))
    check(
        why is None and asked_db == [],
        f"_plan_for_target: a server whose sources do not include ipam issues no statement on ipam_static_entries (got {asked_db}, {why!r})",
    )
    # IPAM installed: no rows, and rows
    w = planner_copy({})
    w._get_db = lambda: FakeDB(selects=[[]])
    plan, _d, _s, _l, _sk, why = w._plan_for_target(dict(ipam_row))
    check(
        why is None and plan["add"] == [],
        f"_plan_for_target, ipam installed with no rows plans as before (got {plan}, {why!r})",
    )
    w = planner_copy({})
    ipam_db = FakeDB(selects=[[{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]])
    w._get_db = lambda: ipam_db
    plan, _d, _s, _l, _sk, why = w._plan_for_target(dict(ipam_row))
    check(
        why is None
        and plan["add"] == [("nas", "10.0.0.5")]
        and any("ipam_static_entries" in s[1] for s in ipam_db.statements),
        f"_plan_for_target, ipam installed with rows plans their names as before (got {plan}, {why!r})",
    )

    # 1.3.3 - the read of IPAM Lite's entries names its family, and an IPAM Lite before 1.10.0 (no such column) is read as it always was
    class _NoColumn(Exception):
        pass

    class _NoColumnErrno(Exception):
        errno = 1054

    class OldIpamDB(FakeDB):
        """An IPAM Lite before 1.10.0: a statement that names `family` is refused with `exc`, every other one answers."""

        def __init__(self, exc, selects=None):
            super().__init__(selects)
            self.exc = exc

        def execute(self, sql, params=()):
            super().execute(sql, params)
            if "family" in sql:
                raise self.exc

    check(
        w._is_unknown_column(_NoColumn(1054, "Unknown column 'family' in 'where clause'"))
        and w._is_unknown_column(_NoColumnErrno())
        and not w._is_unknown_column(_NoTable(1146, "x"))
        and not w._is_unknown_column(_PermErr(1142, "x"))
        and not w._is_unknown_column(Exception()),
        "_is_unknown_column (1.3.3): 1054 by args[0] or by errno, nothing else",
    )
    w = planner_copy({})
    ipam_db = FakeDB(selects=[[{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]])
    w._get_db = lambda: ipam_db
    rows = w._ipam_for_subnets([1, 2])
    asked = [s for s in ipam_db.statements if "ipam_static_entries" in s[1]]
    check(
        rows == [{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]
        and len(asked) == 1
        and "subnet_kind='kea' AND family=4 AND" in asked[0][1]
        and asked[0][2] == (1, 2),
        f"_ipam_for_subnets (1.3.3): with IPAM Lite 1.10.0 the one read asks for family=4 and binds the IPv4 subnet ids (got {asked})",
    )
    for label, exc in (
        ("args[0]", _NoColumn(1054, "Unknown column 'family'")),
        ("errno", _NoColumnErrno("unknown column")),
    ):
        w = planner_copy({"old": "10.0.0.9"})
        old_db = OldIpamDB(exc, selects=[[{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]])
        w._get_db = lambda old_db=old_db: old_db
        rows = w._ipam_for_subnets([1])
        asked = [s[1] for s in old_db.statements]
        check(
            rows == [{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]
            and len(asked) == 2
            and "family=4" in asked[0]
            and "family" not in asked[1]
            and asked[1] == asked[0].replace("AND family=4 ", "")
            and old_db.statements[1][2] == (1,),
            f"_ipam_for_subnets (1.3.3): error 1054 ({label}) is an IPAM Lite before 1.10.0: the read it always was, once (got {asked})",
        )
        old_db = OldIpamDB(exc, selects=[[{"ip": "10.0.0.5", "hostname": "nas", "subnet_id": 1}]])
        w._get_db = lambda old_db=old_db: old_db
        plan, _d, _s, _l, _sk, why = w._plan_for_target(dict(ipam_row))
        check(
            why is None and plan["add"] == [("nas", "10.0.0.5")] and plan["remove"] == ["old"],
            f"_plan_for_target, ipam source (1.3.3): an IPAM Lite with no family column ({label}) plans its names as before (got {plan}, {why!r})",
        )

    class TwiceFailDB(FakeDB):
        """The family read is refused with 1054 and the read without it fails with something else."""

        def execute(self, sql, params=()):
            super().execute(sql, params)
            raise _NoColumn(1054, "Unknown column") if "family" in sql else _GoneErr(2006, "MySQL server has gone away")

    w = planner_copy({"old": "10.0.0.9"})
    twice = TwiceFailDB()
    w._get_db = lambda: twice
    try:
        w._ipam_for_subnets([1])
        raised = None
    except Exception as e:
        raised = e
    check(
        isinstance(raised, w._SourceFailed) and len(twice.statements) == 2,
        f"_ipam_for_subnets (1.3.3): the read without family failing is a failed source, never an empty one (got {raised!r})",
    )
    w = planner_copy({"old": "10.0.0.9"})
    gone = FailDB(_GoneErr(2006, "MySQL server has gone away"))
    w._get_db = lambda: gone
    try:
        w._ipam_for_subnets([1])
        raised = None
    except Exception as e:
        raised = e
    check(
        isinstance(raised, w._SourceFailed) and len(gone.statements) == 1,
        f"_ipam_for_subnets (1.3.3): an error that is not 1054 is not retried without family (got {raised!r}, {gone.statements})",
    )
    import json as _json

    _m = _json.loads(pathlib.Path(ROOT, "manifest.json").read_text(encoding="utf-8"))
    check(
        _m["version"] == "1.3.4"
        and _m["requires_jen"] == "7.4.0"
        and [m["version"] for m in _m["db_migrations"]] == [1, 2, 3, 4, 5, 6, 7],
        "manifest: 1.3.4 still needs Jen 7.4.0 and adds no migration",
    )

    # the saved subnet scope
    bad_scopes = {
        "not JSON": "not json",
        "a JSON object": '{"a": 1}',
        "a list holding a string that is not digits": '["abc"]',
        "a list holding true": "[true]",
        "a list holding a float": "[1.5]",
        "a list holding null": "[null]",
        "JSON null": "null",
        "a JSON number": "5",
        "a missing value": "__missing__",
        "None": None,
        "an empty string": "",
    }
    scope_sentence = (
        "This server's saved subnet selection could not be read. Open the server, choose its subnets again and save."
    )
    for label, value in bad_scopes.items():
        row = {"id": 4, "name": "dns", "kind": "adguard", "sources": "leases", "domain": "lan"}
        if value != "__missing__":
            row["subnet_ids"] = value
        w = planner_copy(ledger_one)
        plan, desired, _s, led, _sk, why = w._plan_for_target(dict(row))
        check(
            plan == NOTHING and desired == {} and why == scope_sentence and w.touched == {"ledger": 0, "fetch": 0},
            f"_plan_for_target, scope {label}: the nothing-plan with the saved-selection sentence, no ledger read, no fetch (got {plan}, {why!r})",
        )
        w = planner_copy(ledger_one)
        fdb = []
        ev = sync_events(w, dict(row), lambda fdb=fdb: fdb.append(FakeDB()) or fdb[-1])
        statements = [s[1] for d_ in fdb for s in d_.statements]
        check(
            ev["add"] == []
            and ev["remove"] == []
            and ev["ledger_write"] == []
            and ev["result"] == [scope_sentence]
            and ev["alert"] == [scope_sentence]
            and statements == [],
            f"_sync_locked, scope {label}: nothing removed or added, no ledger statement, the failure recorded and alerted though the ledger holds a record (got {ev})",
        )
    check(
        scope_sentence == w._SCOPE_INVALID and not issubclass(w._ScopeInvalid, w._SourceFailed),
        "_ScopeInvalid is its own exception, not a _SourceFailed, with the given sentence",
    )
    for label, value, want in (
        ("[]", "[]", []),
        ("[1, 2]", "[1, 2]", [1, 2]),
        ('"[1, 2]" as a string', "[1, 2]", [1, 2]),
        ('["3"]', '["3"]', [3]),
        ("an already-decoded list", [4, "5"], [4, 5]),
    ):
        w = planner_copy(ledger_one)
        check(
            w._target_subnets_strict({"subnet_ids": value}) == want,
            f"_target_subnets_strict: {label} is a valid scope, {want}",
        )
        plan, _d, _s, _l, _sk, why = w._plan_for_target(
            {"id": 4, "subnet_ids": value, "sources": "leases", "domain": "lan"}
        )
        check(why is None, f"_plan_for_target: scope {label} plans as before (got {why!r})")
    w = planner_copy(ledger_one)
    plan = w._plan_for_target({"id": 4, "subnet_ids": "[]", "sources": "leases", "domain": "lan"})[0]
    check(
        plan["remove"] == ["nas"],
        f"_plan_for_target: an empty scope with a ledger record DOES plan its removal, the operator's own choice (got {plan})",
    )
    check(
        w._target_subnets({"subnet_ids": "not json"}) == [] and w._target_subnets({"subnet_ids": "[3]"}) == [3],
        "_target_subnets: the tolerant reader the pages use is as it was",
    )

    ipv6_checks()

    src_now = pathlib.Path(ROOT, "plugin.py").read_text(encoding="utf-8")
    check("urlopen(" not in src_now, "plugin source: no `urlopen(` (every call goes through the no-redirect opener)")

    if failures:
        print(f"\n{len(failures)} check(s) failed")
        return 1
    print("\nall plugin checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
