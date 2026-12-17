"""HTTP API and transactional journal for Exposure Stage 4."""

import os
import re
import socket
import sqlite3
import sys
import threading
from functools import lru_cache, partial
from itertools import groupby
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import journal
import planner
import validation as check
from fleet import Fleet


STATIC = Path(__file__).with_name("dashboard")
DASHBOARD = {
    "/dashboard": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}
READERS = ("ops", "team")
ROUTES = {
    ("GET", "summary"): ("summary", ("ops",), None),
    ("GET", "exposures"): ("exposures", READERS, None),
    ("GET", "advisories", None): ("advisory", ("ops",), "advisory"),
    ("GET", "deployments", None): ("deployment", READERS, "deployment"),
    ("POST", "releases"): ("release", ("feed",), None),
    ("POST", "yanks"): ("yank", ("feed",), None),
    ("POST", "freezes"): ("freeze", READERS, None),
    ("POST", "acceptances"): ("accept", READERS, None),
    ("POST", "advisories"): ("publish", ("feed",), None),
    ("POST", "advisories", None, "amendments"): ("amend", ("feed",), "advisory"),
    ("POST", "advisories", None, "withdrawal"): ("withdraw", ("feed",), "advisory"),
    ("POST", "advisories", None, "exploited"): ("exploit", ("feed",), "advisory"),
    ("POST", "deployments", None, "scans"): ("scan", ("scanner",), "deployment"),
    ("POST", "deployments", None, "changes"): ("change", ("ops",), "deployment"),
    ("POST", "tokens"): ("rotate", ("ops",), None),
    ("POST", "plans"): ("plan", ("ops",), None),
}


def resolve(method, parts, caller, fleet):
    pattern = (method, *parts)
    if len(parts) >= 2 and parts[0] in ("deployments", "advisories"):
        pattern = (method, parts[0], None, *parts[2:])
    route = ROUTES.get(pattern)
    if route is None:
        check.missing()
    action, allowed, resource = route
    if caller[0] not in allowed:
        raise check.Refusal(403, "forbidden", "Caller is not permitted to use this endpoint")
    ident = None
    if resource is not None:
        ident = parts[1]
        if resource == "deployment":
            fleet.deployment(ident, caller)
        elif ident not in fleet.advisories:
            check.missing()
    return action, ident


def read(fleet, action, ident, caller, query):
    if action == "advisory":
        return {"advisory": fleet.advisories[ident].view}

    try:
        pairs = parse_qsl(query, keep_blank_values=True, errors="strict")
    except ValueError:
        check.require(False, "Malformed query")
    options = dict(pairs)
    allowed = {"as_of"}
    if action == "summary":
        allowed.add("known")
    elif action == "exposures":
        allowed.update(("deployment_id", "limit", "after", "ecosystem", "known"))
    check.require(len(pairs) == len(options)
                  and options.keys() <= allowed,
                  "Unexpected query parameters")
    if action == "summary":
        as_of = read_day(fleet, options)
        known = read_known(fleet, options, as_of)
        return fleet.summary(as_of, known)
    if action == "deployment":
        return {"deployment": fleet.deployments[ident].view(read_day(fleet, options))}
    deployment = options.get("deployment_id")
    if deployment is not None:
        fleet.deployment(deployment, caller)
    limit = options.get("limit", "100")
    check.require(re.fullmatch(r"[0-9]+", limit) is not None, "Invalid limit")
    limit = decimal(limit, "limit")
    check.integer(limit, "limit", 1, 500)
    after = "", ""
    if "after" in options:
        after = options["after"].split("/")
        check.require(len(after) == 2 and all(check.matches(check.IDENTIFIER, el) for el in after),
                      "Invalid exposure cursor")
    ecosystem = check.ecosystem(options["ecosystem"]) if "ecosystem" in options else None
    as_of = read_day(fleet, options)
    known = read_known(fleet, options, as_of)
    return fleet.exposures(caller, deployment, limit, after, ecosystem, as_of, known)


def decimal(value, field):
    try:
        return int(value)
    except ValueError:
        check.require(False, f"Invalid {field}")


def read_day(fleet, options):
    if "as_of" in options:
        value = options["as_of"]
        check.require(re.fullmatch(r"[0-9]+", value) is not None, "Invalid as_of")
        day = decimal(value, "as_of")
        check.integer(day, "as_of", fleet.as_of_floor, fleet.day)
        return day


def read_known(fleet, options, as_of):
    if "known" in options:
        check.require(as_of is not None, "known requires as_of")
        value = options["known"]
        check.require(re.fullmatch(r"[0-9]+", value) is not None, "Invalid known")
        day = decimal(value, "known")
        check.integer(day, "known", max(as_of, fleet.known_floor), fleet.day)
        return day


def execute(fleet, action, ident, body, caller, saved_plan=None):
    try:
        return fleet.write(action, ident, body, saved_plan, caller)
    except check.Refusal as refusal:
        return refusal.status, refusal.body


def legacy_response(value):
    if isinstance(value, dict):
        return {key: legacy_response(item) for key, item in value.items() if key != "ecosystem"}
    if isinstance(value, list):
        return [legacy_response(item) for item in value]
    return value


def encode_event(owner, key, path, body, status, response):
    prefix = check.encode([owner, key, path])
    return prefix[:-1] + b"," + body + b",[" + str(status).encode() + b"," + response + b"]]"


def stored_key(field):
    if b"\\" in field:
        key = check.decode(field)
        check.require(check.encode(key) == field, "Invalid journal key encoding")
    else:
        key = field[1:-1].decode("ascii")
    validate_key(key)
    return key


def default_migration():
    return {
        "as_of_floor": 0,
        "known_floor": 0,
        "scan_floor": 0,
        "stage2_events": 0,
        "stage3_events": 0,
    }


class State:
    def __init__(self, initial, migration=None):
        self.initial = initial
        self.fleet = Fleet(initial)
        self.retries = {}
        self.journal = journal.Journal()
        self.scan_receipts = {}
        self.migration = migration or default_migration()
        self.events = 0
        if self.migration["stage3_events"] > 0:
            self.fleet.allow_late_scans = False
        else:
            self.activate_floors()

    def activate_floors(self):
        self.fleet.as_of_floor = self.migration["as_of_floor"]
        self.fleet.known_floor = self.migration["known_floor"]
        self.fleet.scan_floor = self.migration["scan_floor"]
        self.fleet.allow_late_scans = True

    def remember(self, caller, key, path, body_bytes, status, response, event):
        self.retries[(caller, key)] = path, body_bytes, status, response
        if event is not None:
            self.journal.append(event)
        self.events += 1
        if self.migration["stage3_events"] > 0 and self.events == self.migration["stage3_events"]:
            check.require(self.fleet.day == self.migration["scan_floor"],
                          "Invalid migration cutoff day")
            self.activate_floors()

    def restore(self, event, record=True, origin=None, s3_stage2_events=0):
        legacy_only = origin in journal.LEGACY
        if origin in journal.LEGACY or origin in journal.STAGE2:
            stage2_prior = True
            stage3_prior = True
        elif origin in journal.STAGE3:
            stage2_prior = self.events < s3_stage2_events
            stage3_prior = True
        else:
            stage2_prior = self.events < self.migration["stage2_events"]
            stage3_prior = self.events < self.migration["stage3_events"]

        match = SCAN_RECORD.match(event)
        if match is not None:
            check.require(not legacy_only or match[1] is not None, "Invalid Stage 1 journal caller")
            body_bytes, marker, answer = event[match.end():].partition(b",[200,")
            if marker:
                self.restore_scan(match, body_bytes, answer, event if record else None)
                return
        plan = PLAN_RECORD.match(event)
        if plan is not None:
            check.require(not legacy_only or plan["legacy"] is not None,
                          "Invalid Stage 1 journal caller")
            self.restore_plan(plan, event, record, stage2_prior)
            return
        entry = check.decode(event)
        check.require(type(entry) is list and len(entry) == 5, "Invalid journal entry")
        owner, key, path, body, result = entry
        legacy = isinstance(owner, str)
        check.require(not legacy_only or legacy, "Invalid Stage 1 journal caller")
        if legacy:
            check.require(owner in ("ops", "feed", "scanner"), "Invalid journal caller")
            caller = owner, ""
        else:
            check.require(type(owner) is list and len(owner) == 2
                          and all(type(part) is str for part in owner), "Invalid journal caller")
            caller = tuple(owner)
        check.require(type(path) is str
                      and type(result) is list and len(result) == 2, "Invalid journal entry")
        validate_key(key)
        check.require(caller in self.fleet.active_tokens and (caller, key) not in self.retries
                      and path.startswith("/"), "Invalid journal caller or key")
        action, ident = resolve("POST", path[1:].split("/"), caller, self.fleet)
        eco_kind = self.fleet.advisories[ident].view["ecosystem"] if action == "amend" else None
        check.write(action, body, eco_kind)
        if stage3_prior:
            check.require(action not in ("amend", "withdraw", "accept"),
                          "Invalid prior-stage action")
            if action == "exploit":
                check.require("since" not in body, "Invalid prior-stage exploit since")
        if stage2_prior:
            check.require("requires" not in body, "Invalid prior-stage requirements")
        if legacy:
            check.require(action not in ("freeze", "yank") and "ecosystem" not in body,
                          "Invalid Stage 1 journal action")
            if action == "scan":
                check.require(all("ecosystem" not in row for row in body["packages"]),
                              "Invalid Stage 1 scan")
        status, answer = result
        check.require(type(status) is int, "Invalid journal response status")
        check.require(action != "plan" or status != 201, "Invalid stored plan encoding")
        computed_status, computed_answer = execute(self.fleet, action, ident, body, caller)
        check.require(computed_status == status, "Invalid stored response status")
        response = check.encode(answer)
        if stage3_prior and action in ("publish", "exploit") and computed_status in (200, 201):
            computed_answer = {"advisory": {k: v for k, v in computed_answer["advisory"].items()
                                            if k not in ("amended_day", "withdrawn_day")}}
        if stage2_prior and action == "release" and computed_status == 201:
            computed_answer = {"release": {k: v for k, v in computed_answer["release"].items()
                                           if k != "requires"}}
        computed = legacy_response(computed_answer) if legacy else computed_answer
        check.require(check.encode(computed) == response, "Invalid stored response")
        body_bytes = check.encode(body)
        check.require(encode_event(owner, key, path, body_bytes, status, response) == event,
                      "Invalid journal encoding")
        self.remember(caller, key, path, body_bytes, status, response, event if record else None)

    def restore_scan(self, match, body_bytes, answer, event):
        legacy, key_field, deployment = match.groups()
        key = stored_key(key_field)
        ident = deployment.decode("ascii")
        caller = "scanner", ""
        check.require(caller in self.fleet.active_tokens and (caller, key) not in self.retries,
                      "Invalid journal caller or key")
        self.fleet.deployment(ident, caller)
        body_prefix = SCAN_BODY.match(body_bytes)
        check.require(body_prefix is not None and body_bytes.endswith(b"}"), "Invalid stored scan")
        day = int(body_prefix[1])
        inventory, packages, legacy_packages = scan_inventory(body_bytes[body_prefix.end():-1])
        if legacy:
            check.require(legacy_packages is not None, "Invalid Stage 1 scan")
            packages = legacy_packages
        dep = self.fleet.scan(ident, inventory, day)
        if dep.last_scan_day == day and dep.packages is inventory:
            receipt = self.scan_receipts.get(ident)
            if receipt is None or receipt[0] is not dep.settings:
                template = {"deployment": {**dep.settings, "last_scan_day": None, "packages": None}}
                start, _, end = check.encode(template).partition(b'null,"packages":null')
                receipt = self.scan_receipts[ident] = dep.settings, start, end
            _, start, end = receipt
            response = start + body_prefix[1] + b',"packages":' + packages + end
        else:
            response = check.encode({"deployment": dep.view()})
        check.require(answer == response + b"]]", "Invalid stored scan response")
        self.remember(caller, key, f"/deployments/{ident}/scans", body_bytes, 200, response, event)

    def restore_plan(self, match, event, record, stage2_prior):
        key = stored_key(match["key"])
        caller = "ops", ""
        check.require(caller in self.fleet.active_tokens and (caller, key) not in self.retries,
                      "Invalid journal caller or key")
        day, slots = int(match["day"]), int(match["slots"])
        check.integer(slots, "slots", 0, 1000)
        check.require(event.endswith(b"}}]]"), "Invalid stored plan ending")
        options = plan_groups(event[match.end():-4], match["legacy"] is not None)
        recorded = planner.validate_targets(self.fleet, day, slots, options, prior=stage2_prior)
        self.fleet.write("plan", None, {"day": day, "slots": slots}, saved_plan=recorded)
        response = event[match.start("response"):-2]
        self.remember(caller, key, "/plans", match["body"], 201, response, event if record else None)

    @classmethod
    def import_document(cls, payload):
        initial, records, format_name, migration = journal.read(payload)
        prior_format = format_name in (*journal.LEGACY, *journal.STAGE2, *journal.STAGE3)
        if prior_format:
            state = cls(initial)
            state.fleet.allow_late_scans = False
            s3_stage2_events = migration["events"] if format_name in journal.STAGE3 else 0
            replay = partial(state.restore, origin=format_name, s3_stage2_events=s3_stage2_events)
        else:
            check.require(
                migration["stage3_events"] > 0
                or (migration["as_of_floor"] == 0 and migration["known_floor"] == 0
                    and migration["scan_floor"] == 0),
                "Invalid migration metadata",
            )
            state = cls(initial, migration)
            replay = state.restore
        try:
            if format_name in journal.COMPRESSED:
                state.journal.restore_blocks(records, replay)
            else:
                for event in records:
                    replay(event)
        except check.Refusal:
            check.require(False, "Invalid export journal")
        if prior_format:
            highest = state.fleet.day
            total = state.events
            if format_name in journal.STAGE3:
                check.require(migration["events"] <= total and migration["floor"] <= highest,
                              "Invalid Stage 3 migration metadata")
                state.migration = {
                    "as_of_floor": migration["floor"],
                    "known_floor": highest,
                    "scan_floor": highest,
                    "stage2_events": migration["events"],
                    "stage3_events": total,
                }
            else:
                state.migration = {
                    "as_of_floor": highest,
                    "known_floor": highest,
                    "scan_floor": highest,
                    "stage2_events": total,
                    "stage3_events": total,
                }
            state.activate_floors()
        else:
            check.require(
                state.migration["stage3_events"] <= state.events
                and state.migration["as_of_floor"] <= state.migration["known_floor"] <= state.fleet.day
                and state.migration["scan_floor"] <= state.fleet.day,
                "Invalid migration metadata",
            )
        return state


JOURNAL_STRING = rb'"(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\.)*"'
SCAN_RECORD = re.compile(
    rb'^\[(?:("scanner")|\["scanner",""\]),'
    rb'(' + JOURNAL_STRING + rb'),"/deployments/([A-Za-z0-9_.:-]+)/scans",')
SCAN_BODY = re.compile(rb'^\{"day":(0|[1-9][0-9]*),"packages":')
PLAN_RECORD = re.compile(
    rb'^\[(?:(?P<legacy>"ops")|\["ops",""\]),(?P<key>' + JOURNAL_STRING + rb'),"/plans",'
    rb'(?P<body>\{"day":(?P<day>0|[1-9][0-9]*),"slots":(?P<slots>0|[1-9][0-9]{0,3})\}),'
    rb'\[201,(?P<response>\{)"plan":\{"day":(?P=day),"slots":(?P=slots),"upgrades":')
PLAN_DEPLOYMENT = re.compile(rb'"deployment_id":"([A-Za-z0-9_.:-]{1,64})","')
PLAN_TARGET = re.compile(rb'(?:ecosystem":"(plain|wren|heron|crane)",")?'
                         rb'package":"([a-z0-9][a-z0-9-]{0,63})",'
                         rb'"version":"([0-9A-Za-z.!~+:-]{1,64})"')


@lru_cache(maxsize=1024)
def plan_deployment(field):
    match = PLAN_DEPLOYMENT.fullmatch(field)
    check.require(match is not None, "Invalid stored deployment")
    return match[1].decode("ascii")


@lru_cache(maxsize=4096)
def plan_target(tail, legacy):
    match = PLAN_TARGET.fullmatch(tail)
    check.require(match is not None and (match[1] is None) == legacy, "Invalid stored target")
    kind, package, version = match.groups()
    return ((kind or b"plain").decode("ascii"), package.decode("ascii")), version.decode("ascii")


def plan_groups(payload, legacy):
    if payload == b"[]":
        return
    check.require(payload.startswith(b"[{") and payload.endswith(b"}]"), "Invalid stored upgrades")
    deployments_and_targets = (row.partition(b'","') for row in payload[2:-2].split(b"},{"))
    for tail, members in groupby(deployments_and_targets, key=lambda row: row[2]):
        package, spelling = plan_target(tail, legacy)
        yield package, spelling, (plan_deployment(ident + sep) for ident, sep, _ in members)


@lru_cache(maxsize=1024)
def scan_inventory(payload):
    if payload == b"[]":
        return {}, payload, payload
    check.require(payload.startswith(b"[{") and payload.endswith(b"}]"), "Invalid stored inventory")
    rows = payload[2:-2].split(b"},{")
    packages = sorted((scan_package(row) for row in rows), key=lambda row: row[0])
    inventory = {key: version for key, version, _, _ in packages}
    check.require(len(inventory) == len(rows), "Duplicate stored package")
    current = b"[" + b",".join(row for _, _, row, _ in packages) + b"]"
    legacy = b"[" + b",".join(row for _, _, _, row in packages) + b"]" if all(
        row is not None for _, _, _, row in packages) else None
    return inventory, current, legacy


@lru_cache(maxsize=4096)
def scan_package(payload):
    canonical = b"{" + payload + b"}"
    row = check.decode(canonical)
    check.scan([row])
    check.require(check.encode(row) == canonical, "Invalid stored package encoding")
    key = check.package_key(row)
    legacy = canonical if "ecosystem" not in row else None
    return key, row["version"], check.encode(dict(row, ecosystem=key[0])), legacy


def validate_key(key):
    check.require(type(key) is str and 1 <= len(key) <= 200, "Invalid Idempotency-Key")


class Store:
    def __init__(self, filename):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS initial (payload BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS events (sequence INTEGER PRIMARY KEY, "
                        "payload BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS checkpoints (sequence INTEGER PRIMARY KEY, "
                        "payload BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS migration (payload BLOB NOT NULL)")
        self.state = self.load()

    def load(self):
        initial = self.db.execute("SELECT payload FROM initial").fetchone()
        migration = self.db.execute("SELECT payload FROM migration").fetchone()
        state = State(check.decode(initial[0]) if initial else None,
                      check.decode(migration[0]) if migration else None)
        blocks = self.db.execute("SELECT payload FROM checkpoints ORDER BY sequence")
        state.journal.restore_blocks((block for (block,) in blocks), state.restore)
        for (event,) in self.db.execute("SELECT payload FROM events ORDER BY sequence"):
            state.restore(event)
        return state

    def install(self, state):
        blocks, tail, _ = state.journal.snapshot()
        if tail:
            blocks.append(journal.pack(tail))
        with self.lock:
            with self.db:
                self.db.execute("DELETE FROM initial")
                self.db.execute("DELETE FROM events")
                self.db.execute("DELETE FROM checkpoints")
                self.db.execute("DELETE FROM migration")
                self.db.execute("INSERT INTO migration (payload) VALUES (?)",
                                (check.encode(state.migration),))
                self.db.execute("INSERT INTO initial (payload) VALUES (?)",
                                (check.encode(state.initial),))
                self.db.executemany("INSERT INTO checkpoints (payload) VALUES (?)",
                                    ((block,) for block in blocks))
            self.state = state

    def request(self, method, path, parts, query, headers, raw):
        if method == "GET" and parts == ["health"]:
            return 200, b'{"status":"ok"}'
        if parts and parts[0] == "_test":
            return self.transfer(method, parts[1:], raw)

        with self.lock:
            state = self.state
            scheme, sep, credential = headers.get("Authorization", "").partition(" ")
            caller = None
            if sep and scheme.lower() == "bearer" and credential:
                caller = state.fleet.tokens.get(credential)
                if caller is None:
                    try:
                        caller = state.fleet.tokens.get(credential.encode("latin1").decode("utf-8"))
                    except UnicodeError:
                        pass
            if caller is None:
                raise check.Refusal(401, "unauthenticated", "Unknown or missing bearer token")
            action, ident = resolve(method, parts, caller, state.fleet)
            if method == "GET":
                return 200, check.encode(read(state.fleet, action, ident, caller, query))
            body = check.decode(raw)
            eco_kind = state.fleet.advisories[ident].view["ecosystem"] if action == "amend" else None
            check.write(action, body, eco_kind)
            key_headers = headers.get_all("Idempotency-Key", [])
            check.require(len(key_headers) == 1, "Expected one Idempotency-Key")
            key = key_headers[0]
            validate_key(key)
            return self.write(state, caller, key, path, action, ident, body)

    def write(self, state, caller, key, path, action, ident, body):
        body_bytes = check.encode(body)
        previous = state.retries.get((caller, key))
        if previous is not None:
            old_path, old_body, status, response = previous
            if (path, body_bytes) != (old_path, old_body):
                check.conflict("idempotency_key_reuse", "Key was used for another request")
            return status, response
        try:
            status, answer = execute(state.fleet, action, ident, body, caller)
            response = check.encode(answer)
            event = encode_event(caller, key, path, body_bytes, status, response)
            with self.db:
                self.db.execute("INSERT INTO events (payload) VALUES (?)", (event,))
            state.remember(caller, key, path, body_bytes, status, response, event)
        except Exception:
            self.state = self.load()
            raise
        return status, response

    def transfer(self, method, parts, raw):
        if method == "GET" and parts == ["export"]:
            with self.lock:
                state = self.state
                initial, snapshot, migration = state.initial, state.journal.snapshot(), state.migration
            return 200, journal.document(initial, snapshot, migration)
        if method == "POST" and parts == ["reset"]:
            initial = check.decode(raw)
            check.reset(initial)
            self.install(State(initial))
            return 204, b""
        if method == "POST" and parts == ["import"]:
            self.install(State.import_document(raw))
            return 204, b""
        check.missing()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.request.settimeout(15)
        super().setup()

    def log_message(self, *_):
        pass

    def body(self):
        length = self.headers.get("Content-Length", "0")
        if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]+", length):
            self.close_connection = True
            return b""
        return self.rfile.read(int(length))

    def handle_request(self):
        content_type = "application/json"
        try:
            parsed = urlsplit(self.path)
            parts = [unquote(part) for part in parsed.path[1:].split("/")]
            if any("/" in part for part in parts):
                parts = parsed.path[1:].split("/")
            path = "/" + "/".join(parts)
            asset = DASHBOARD.get(path) if self.command == "GET" else None
            if asset is not None:
                status, response, content_type = 200, self.server.assets[path], asset[1]
            else:
                raw = self.body()
                status, response = self.server.store.request(
                    self.command, path, parts, parsed.query, self.headers, raw)
        except check.Refusal as refusal:
            status, response = refusal.status, check.encode(refusal.body)
        except (OSError, OverflowError):
            self.close_connection = True
            return
        except ValueError:
            status, response = 422, b'{"error":{"code":"validation_failed","message":"Invalid request"}}'
        except Exception as error:
            print(f"Request failed: {type(error).__name__}", file=sys.stderr)
            status, response = 500, b'{"error":{"code":"internal_error","message":"Request failed"}}'
        try:
            self.send_response(status)
            if response:
                self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            if content_type.startswith("text/html"):
                self.send_header("Content-Security-Policy", "default-src 'self'; "
                                 "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        except OSError:
            self.close_connection = True

    do_GET = handle_request
    do_POST = handle_request


class Server(ThreadingHTTPServer):
    request_queue_size = 128


if __name__ == "__main__":
    sys.set_int_max_str_digits(0)
    filename = Path(os.environ.get("EXPOSURE_DB", "data/exposure.sqlite3"))
    filename.parent.mkdir(parents=True, exist_ok=True)
    store = Store(filename)
    with Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler) as server:
        server.store = store
        server.assets = {path: (STATIC / filename).read_bytes()
                         for path, (filename, _) in DASHBOARD.items()}
        server.serve_forever()
