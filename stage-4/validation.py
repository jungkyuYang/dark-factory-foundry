"""Request grammar and error responses for Exposure Stage 4."""

import json
import re

from versions import ECOSYSTEMS, order


class Refusal(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.body = {"error": {"code": code, "message": message}}


def require(condition, message):
    if not condition:
        raise Refusal(422, "validation_failed", message)


def missing():
    raise Refusal(404, "not_found", "Resource not found")


def conflict(code, message):
    raise Refusal(409, code, message)


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()


def decode(raw):
    def object_fields(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate JSON field")
        return result

    def constant(_):
        require(False, "Expected a JSON value")

    try:
        return json.loads(raw, object_pairs_hook=object_fields, parse_constant=constant)
    except (ValueError, RecursionError):
        require(False, "Malformed JSON")


IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def text(pattern, value, field):
    require(matches(pattern, value), f"Invalid {field}")


def ecosystem(value):
    require(value in ECOSYSTEMS, "Invalid ecosystem")
    return value


def package_key(body):
    return body.get("ecosystem", "plain"), body["package"]


def version(kind, value):
    require(isinstance(value, str), "Invalid version")
    try:
        return order(kind, value)
    except ValueError:
        require(False, "Invalid version")


def integer(value, field, low, high=None):
    require(type(value) is int and value >= low and (high is None or value <= high),
            f"Invalid {field}")


def fields(body, required, optional=()):
    require(isinstance(body, dict) and set(required) <= body.keys()
            and body.keys() <= set(required).union(optional), "Unexpected or missing fields")


def token(value):
    require(isinstance(value, str) and bool(value), "Expected a non-empty token")


def settings(body):
    if "criticality" in body:
        integer(body["criticality"], "criticality", 1, 5)
    if "windows" in body:
        windows = body["windows"]
        require(type(windows) is list and 1 <= len(windows) <= 7, "Invalid windows")
        for window in windows:
            integer(window, "window", 0, 6)
        require(len(windows) == len(set(windows)), "Duplicate windows")


def reset(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    require(type(body["teams"]) is list and type(body["deployments"]) is list,
            "Expected team and deployment lists")
    tokens = [body[key] for key in ("feed_token", "scanner_token", "ops_token")]
    teams = set()
    for team in body["teams"]:
        fields(team, ("team_id", "token"))
        ident = team["team_id"]
        text(IDENTIFIER, ident, "team_id")
        require(ident not in teams, "Duplicate team_id")
        teams.add(ident)
        tokens.append(team["token"])
    for value in tokens:
        token(value)
    require(len(tokens) == len(set(tokens)), "Duplicate token")
    deployments = set()
    for deployment in body["deployments"]:
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        ident = deployment["deployment_id"]
        text(IDENTIFIER, ident, "deployment_id")
        text(IDENTIFIER, deployment["team_id"], "team_id")
        require(deployment["team_id"] in teams, "Unknown team_id")
        require(ident not in deployments, "Duplicate deployment_id")
        deployments.add(ident)
        settings(deployment)


def ranges_list(kind, ranges):
    require(type(ranges) is list and 1 <= len(ranges) <= 10, "Invalid ranges")
    for interval in ranges:
        bounds(kind, interval)


def advisory(body):
    text(IDENTIFIER, body["advisory_id"], "advisory_id")
    text(PACKAGE, body["package"], "package")
    integer(body["severity"], "severity", 0, 100)
    integer(body["likelihood"], "likelihood", 0, 1000)
    kind = ecosystem(package_key(body)[0])
    ranges_list(kind, body["ranges"])


def bounds(kind, interval):
    fields(interval, ("introduced", "fixed"))
    start, end = interval["introduced"], interval["fixed"]
    lower = None if start is None else version(kind, start)
    upper = None if end is None else version(kind, end)
    require(lower is None or upper is None or lower < upper,
            "Range must have increasing bounds")


def requirements(body):
    needs = body.get("requires", [])
    require(type(needs) is list and len(needs) <= 10, "Invalid requirements")
    seen = {body["package"]}
    kind = package_key(body)[0]
    for row in needs:
        fields(row, ("package", "range"))
        name = row["package"]
        text(PACKAGE, name, "package")
        require(name not in seen, "Duplicate or self requirement")
        seen.add(name)
        bounds(kind, row["range"])


def scan(packages):
    require(type(packages) is list, "Expected a package list")
    seen = set()
    for package in packages:
        fields(package, ("package", "version"), ("ecosystem",))
        name = package_key(package)
        text(PACKAGE, name[1], "package")
        version(ecosystem(name[0]), package["version"])
        require(name not in seen, "Duplicate scanned package")
        seen.add(name)


def write(action, body, ecosystem_kind=None):
    if action in ("release", "yank"):
        fields(body, ("day", "package", "version"),
               ("ecosystem", "requires") if action == "release" else ("ecosystem",))
        text(PACKAGE, body["package"], "package")
        version(ecosystem(package_key(body)[0]), body["version"])
        if action == "release":
            requirements(body)
    elif action == "publish":
        fields(body, ("day", "advisory_id", "package", "ranges", "severity", "likelihood"),
               ("ecosystem",))
        advisory(body)
    elif action == "amend":
        fields(body, ("day",), ("ranges", "severity"))
        require(len(body) > 1, "Expected an advisory amendment")
        if "severity" in body:
            integer(body["severity"], "severity", 0, 100)
        if "ranges" in body:
            ranges_list(ecosystem_kind, body["ranges"])
    elif action == "withdraw":
        fields(body, ("day",))
    elif action == "exploit":
        fields(body, ("day",), ("since",))
        integer(body["day"], "day", 0)
        if "since" in body:
            integer(body["since"], "since", 0, body["day"])
    elif action == "scan":
        fields(body, ("day", "packages"))
        scan(body["packages"])
    elif action == "change":
        fields(body, ("day",), ("criticality", "windows"))
        require(len(body) > 1, "Expected a deployment change")
        settings(body)
    elif action == "plan":
        fields(body, ("day", "slots"))
        integer(body["slots"], "slots", 0, 1000)
    elif action == "freeze":
        fields(body, ("deployment_id", "from", "until", "day"))
        text(IDENTIFIER, body["deployment_id"], "deployment_id")
        integer(body["day"], "day", 0)
        integer(body["from"], "from", body["day"])
        integer(body["until"], "until", body["from"])
    elif action == "accept":
        fields(body, ("deployment_id", "advisory_id", "until", "day"))
        text(IDENTIFIER, body["deployment_id"], "deployment_id")
        text(IDENTIFIER, body["advisory_id"], "advisory_id")
        integer(body["day"], "day", 0)
        integer(body["until"], "until", body["day"])
    elif action == "rotate":
        fields(body, ("day", "token"), ("role", "team_id"))
        require(len(body) == 3, "Expected exactly one token owner")
        token(body["token"])
        if "role" in body:
            require(body["role"] in ("feed", "scanner"), "Invalid role")
        else:
            text(IDENTIFIER, body["team_id"], "team_id")
    else:
        raise ValueError("Unknown write action")
    integer(body["day"], "day", 0)
