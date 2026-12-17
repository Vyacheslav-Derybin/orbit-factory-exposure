from __future__ import annotations

import bisect
import copy
import hashlib
import json
import os
import re
import sys
import threading
import traceback
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VER_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
EXPORT_FORMAT = "exposure-stage1-export-1"

M_EXPLOITED = re.compile(r"^/advisories/([^/]+)/exploited$")
M_ADV = re.compile(r"^/advisories/([^/]+)$")
M_SCANS = re.compile(r"^/deployments/([^/]+)/scans$")
M_CHANGES = re.compile(r"^/deployments/([^/]+)/changes$")
M_DEP = re.compile(r"^/deployments/([^/]+)$")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str | None = None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message or code


def validation_error() -> None:
    raise ApiError(422, "validation_failed")


@lru_cache(maxsize=None)
def version_tuple(text: str):
    if not isinstance(text, str):
        return None
    found = VER_RE.fullmatch(text)
    if not found:
        return None
    return tuple(int(part) for part in found.groups())


def valid_version(value) -> bool:
    return isinstance(value, str) and version_tuple(value) is not None


def valid_package(value) -> bool:
    return isinstance(value, str) and PKG_RE.fullmatch(value) is not None


def valid_id(value) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def canonical_json(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def is_int(value) -> bool:
    return type(value) is int


def check_object(value):
    if not isinstance(value, dict):
        validation_error()
    return value


def check_keys(value, required, optional=()):
    check_object(value)
    allowed = set(required) | set(optional)
    for key in value:
        if key not in allowed:
            validation_error()
    for key in required:
        if key not in value:
            validation_error()


def check_day(value) -> int:
    if not is_int(value) or value < 0:
        validation_error()
    return value


def check_int_range(value, low: int, high: int) -> int:
    if not is_int(value) or value < low or value > high:
        validation_error()
    return value


def check_nonempty_string(value) -> str:
    if not isinstance(value, str) or value == "":
        validation_error()
    return value


def check_windows(value) -> list[int]:
    if not isinstance(value, list) or len(value) == 0:
        validation_error()
    seen = set()
    result = []
    for item in value:
        if not is_int(item) or item < 0 or item > 6:
            validation_error()
        if item in seen:
            validation_error()
        seen.add(item)
        result.append(item)
    return result


def parse_json_object(raw: bytes) -> dict:
    if not raw:
        validation_error()
    try:
        text = raw.decode("utf-8")
        def bad_constant(_value):
            raise ValueError("bad constant")
        value = json.loads(text, parse_constant=bad_constant)
    except Exception:
        validation_error()
    if not isinstance(value, dict):
        validation_error()
    return value


def validate_reset(body: dict) -> dict:
    check_keys(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    feed_token = check_nonempty_string(body["feed_token"])
    scanner_token = check_nonempty_string(body["scanner_token"])
    ops_token = check_nonempty_string(body["ops_token"])
    token_set = set()
    for token in (feed_token, scanner_token, ops_token):
        if token in token_set:
            validation_error()
        token_set.add(token)
    teams_raw = body["teams"]
    if not isinstance(teams_raw, list):
        validation_error()
    teams = {}
    team_ids = set()
    for item in teams_raw:
        check_keys(item, ("team_id", "token"))
        team_id = item["team_id"]
        if not valid_id(team_id) or team_id in team_ids:
            validation_error()
        token = check_nonempty_string(item["token"])
        if token in token_set:
            validation_error()
        token_set.add(token)
        team_ids.add(team_id)
        teams[team_id] = {"team_id": team_id, "token": token}
    deployments_raw = body["deployments"]
    if not isinstance(deployments_raw, list):
        validation_error()
    deployments = {}
    for item in deployments_raw:
        check_keys(item, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id = item["deployment_id"]
        if not valid_id(deployment_id) or deployment_id in deployments:
            validation_error()
        team_id = item["team_id"]
        if not valid_id(team_id) or team_id not in teams:
            validation_error()
        criticality = check_int_range(item["criticality"], 1, 5)
        windows = check_windows(item["windows"])
        deployments[deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "criticality": criticality,
            "windows": windows,
            "packages": {},
            "last_scan_day": None,
        }
    tokens = {}
    for team_id, team in teams.items():
        tokens[team["token"]] = {"role": "team", "team_id": team_id}
    tokens[feed_token] = {"role": "feed"}
    tokens[scanner_token] = {"role": "scanner"}
    tokens[ops_token] = {"role": "ops"}
    state = empty_state()
    state["teams"] = teams
    state["deployments"] = deployments
    state["feed_token"] = feed_token
    state["scanner_token"] = scanner_token
    state["ops_token"] = ops_token
    state["tokens"] = tokens
    state["token_history"] = sorted(token_set)
    return state


def validate_release(body: dict) -> dict:
    check_keys(body, ("package", "version", "day"))
    package = body["package"]
    if not valid_package(package):
        validation_error()
    version = body["version"]
    if not valid_version(version):
        validation_error()
    day = check_day(body["day"])
    return {"package": package, "version": version, "day": day}


def validate_ranges(value) -> list[dict]:
    if not isinstance(value, list) or len(value) < 1 or len(value) > 10:
        validation_error()
    ranges = []
    for item in value:
        check_keys(item, ("introduced", "fixed"))
        introduced = item["introduced"]
        fixed = item["fixed"]
        if introduced is not None and not valid_version(introduced):
            validation_error()
        if fixed is not None and not valid_version(fixed):
            validation_error()
        if introduced is not None and fixed is not None:
            if version_tuple(introduced) >= version_tuple(fixed):
                validation_error()
        ranges.append({"introduced": introduced, "fixed": fixed})
    return ranges


def validate_advisory(body: dict) -> dict:
    check_keys(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    advisory_id = body["advisory_id"]
    if not valid_id(advisory_id):
        validation_error()
    package = body["package"]
    if not valid_package(package):
        validation_error()
    ranges = validate_ranges(body["ranges"])
    severity = check_int_range(body["severity"], 0, 100)
    likelihood = check_int_range(body["likelihood"], 0, 1000)
    day = check_day(body["day"])
    return {"advisory_id": advisory_id, "package": package, "ranges": ranges,
            "severity": severity, "likelihood": likelihood, "day": day}


def validate_exploited(body: dict) -> dict:
    check_keys(body, ("day",))
    return {"day": check_day(body["day"])}


def validate_scan(body: dict) -> dict:
    check_keys(body, ("day", "packages"))
    day = check_day(body["day"])
    raw_packages = body["packages"]
    if not isinstance(raw_packages, list):
        validation_error()
    packages = {}
    ordered = []
    for item in raw_packages:
        check_keys(item, ("package", "version"))
        package = item["package"]
        if not valid_package(package):
            validation_error()
        version = item["version"]
        if not valid_version(version):
            validation_error()
        if package in packages:
            validation_error()
        packages[package] = version
        ordered.append({"package": package, "version": version})
    ordered.sort(key=lambda row: row["package"])
    return {"day": day, "packages": packages, "ordered": ordered}


def validate_change(body: dict) -> dict:
    check_object(body)
    allowed = {"day", "criticality", "windows"}
    for key in body:
        if key not in allowed:
            validation_error()
    if "day" not in body:
        validation_error()
    if "criticality" not in body and "windows" not in body:
        validation_error()
    result = {"day": check_day(body["day"])}
    if "criticality" in body:
        result["criticality"] = check_int_range(body["criticality"], 1, 5)
    if "windows" in body:
        result["windows"] = check_windows(body["windows"])
    return result


def validate_token_change(body: dict) -> dict:
    check_object(body)
    allowed = {"day", "token", "role", "team_id"}
    for key in body:
        if key not in allowed:
            validation_error()
    if "day" not in body or "token" not in body:
        validation_error()
    day = check_day(body["day"])
    token = check_nonempty_string(body["token"])
    has_role = "role" in body
    has_team = "team_id" in body
    if has_role == has_team:
        validation_error()
    if has_role:
        role = body["role"]
        if not isinstance(role, str) or role not in ("feed", "scanner"):
            validation_error()
        return {"day": day, "token": token, "role": role}
    team_id = body["team_id"]
    if not valid_id(team_id):
        validation_error()
    return {"day": day, "token": token, "team_id": team_id}


def validate_plan(body: dict) -> dict:
    check_keys(body, ("day", "slots"))
    return {"day": check_day(body["day"]), "slots": check_int_range(body["slots"], 0, 1000)}


def empty_state() -> dict:
    return {
        "accepted_day": 0,
        "teams": {},
        "deployments": {},
        "feed_token": "",
        "scanner_token": "",
        "ops_token": "",
        "tokens": {},
        "token_history": [],
        "releases": {},
        "advisories": {},
        "exposures": [],
        "scans": [],
        "changes": [],
        "new_tokens": [],
        "plans": {},
        "idem": {},
    }


def fix_by_day(opened_day: int, severity: int) -> int:
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def contains_ranges(version_text: str, ranges) -> bool:
    target = version_tuple(version_text)
    for item in ranges:
        introduced = item["introduced"]
        fixed = item["fixed"]
        if introduced is not None and target < version_tuple(introduced):
            continue
        if fixed is not None and target >= version_tuple(fixed):
            continue
        return True
    return False


def contains_ranges_tuples(target, range_tuples) -> bool:
    for introduced, fixed in range_tuples:
        if introduced is not None and target < introduced:
            continue
        if fixed is not None and target >= fixed:
            continue
        return True
    return False


class Store:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.state = empty_state()
        self.open_index = {}
        self.adv_index = {}
        self.load()

    def rebuild_indices(self):
        open_index = {}
        for exposure in self.state.get("exposures", []):
            if exposure.get("closed_day") is None:
                open_index.setdefault(exposure["deployment_id"], {})[exposure["advisory_id"]] = exposure
        self.open_index = open_index
        adv_index = {}
        for advisory_id, advisory in self.state.get("advisories", {}).items():
            adv_index.setdefault(advisory["package"], []).append(advisory_id)
        self.adv_index = adv_index

    def load(self):
        if not os.path.isfile(self.path):
            return
        try:
            with open(self.path, "rb") as handle:
                raw = handle.read()
        except OSError:
            return
        records = []
        index = 0
        size = len(raw)
        last_good = 0
        while index < size:
            end = raw.find(b"\n", index)
            if end == -1:
                break
            line = raw[index:end]
            if not line.strip():
                index = end + 1
                last_good = index
                continue
            try:
                record = json.loads(line.decode("utf-8"))
            except Exception:
                break
            if not isinstance(record, dict):
                break
            records.append(record)
            index = end + 1
            last_good = index
        if last_good < size:
            try:
                with open(self.path, "r+b") as handle:
                    handle.truncate(last_good)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError:
                pass
        self.state = empty_state()
        self.rebuild_indices()
        for record in records:
            kind = record.get("t")
            if kind == "snapshot":
                snapshot = record.get("state")
                if isinstance(snapshot, dict):
                    self.state = copy.deepcopy(snapshot)
                    self.rebuild_indices()
            elif kind == "mut":
                op = record.get("op")
                data = record.get("data")
                try:
                    if op != "none":
                        self.apply_op(op, data)
                except Exception:
                    continue
                idem = record.get("idem")
                if isinstance(idem, dict):
                    caller = idem.get("caller")
                    key = idem.get("key")
                    if isinstance(caller, str) and isinstance(key, str):
                        self.state["idem"].setdefault(caller, {})[key] = {
                            "path": idem.get("path"),
                            "body": idem.get("body"),
                            "status": idem.get("status"),
                            "response": idem.get("response"),
                        }

    def append_record(self, record: dict):
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                view = view[written:]
        finally:
            os.close(fd)

    def write_snapshot(self, snapshot: dict):
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        record = {"t": "snapshot", "state": snapshot}
        line = (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        temp_path = self.path + ".tmp"
        with open(temp_path, "wb") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, self.path)
        try:
            dir_fd = os.open(directory or ".", os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

    def replace_snapshot(self, snapshot: dict):
        self.write_snapshot(snapshot)
        self.state = snapshot
        self.rebuild_indices()

    def add_exposure(self, deployment_id: str, advisory: dict, version: str, day: int):
        exposure = {
            "deployment_id": deployment_id,
            "advisory_id": advisory["advisory_id"],
            "package": advisory["package"],
            "version": version,
            "opened_day": day,
            "fix_by": fix_by_day(day, advisory["severity"]),
            "closed_day": None,
        }
        self.state["exposures"].append(exposure)
        self.open_index.setdefault(deployment_id, {})[advisory["advisory_id"]] = exposure

    def refresh_deployment_exposures(self, deployment_id: str, day: int):
        deployment = self.state["deployments"][deployment_id]
        packages = deployment["packages"]
        holding = {}
        for package, version in packages.items():
            for advisory_id in self.adv_index.get(package, ()):
                advisory = self.state["advisories"][advisory_id]
                if contains_ranges(version, advisory["ranges"]):
                    holding[advisory_id] = (package, version)
        current = self.open_index.get(deployment_id)
        if current:
            for advisory_id in list(current.keys()):
                if advisory_id not in holding:
                    exposure = current.pop(advisory_id)
                    exposure["closed_day"] = day
            if not current:
                self.open_index.pop(deployment_id, None)
        for advisory_id, (package, version) in holding.items():
            existing = self.open_index.get(deployment_id, {}).get(advisory_id)
            if existing is not None:
                existing["version"] = version
            else:
                advisory = self.state["advisories"][advisory_id]
                self.add_exposure(deployment_id, advisory, version, day)

    def apply_op(self, op: str, data: dict):
        state = self.state
        if op == "release":
            state["releases"].setdefault(data["package"], {})[data["version"]] = data["day"]
            state["accepted_day"] = max(state["accepted_day"], data["day"])
        elif op == "advisory":
            advisory = {
                "advisory_id": data["advisory_id"],
                "package": data["package"],
                "ranges": copy.deepcopy(data["ranges"]),
                "severity": data["severity"],
                "likelihood": data["likelihood"],
                "published_day": data["day"],
                "exploited_day": None,
            }
            state["advisories"][advisory["advisory_id"]] = advisory
            self.adv_index.setdefault(advisory["package"], []).append(advisory["advisory_id"])
            for deployment_id, deployment in state["deployments"].items():
                version = deployment["packages"].get(advisory["package"])
                if version is not None and contains_ranges(version, advisory["ranges"]):
                    if advisory["advisory_id"] not in self.open_index.get(deployment_id, {}):
                        self.add_exposure(deployment_id, advisory, version, data["day"])
            state["accepted_day"] = max(state["accepted_day"], data["day"])
        elif op == "exploited":
            advisory = state["advisories"][data["advisory_id"]]
            advisory["exploited_day"] = data["day"]
            state["accepted_day"] = max(state["accepted_day"], data["day"])
        elif op == "scan":
            deployment_id = data["deployment_id"]
            day = data["day"]
            deployment = state["deployments"][deployment_id]
            packages = dict(data["packages"])
            deployment["packages"] = packages
            deployment["last_scan_day"] = day
            self.refresh_deployment_exposures(deployment_id, day)
            ordered = [{"package": package, "version": version}
                       for package, version in sorted(packages.items())]
            state["scans"].append({"deployment_id": deployment_id, "day": day, "packages": ordered})
            state["accepted_day"] = max(state["accepted_day"], day)
        elif op == "change":
            deployment_id = data["deployment_id"]
            deployment = state["deployments"][deployment_id]
            record = {"deployment_id": deployment_id, "day": data["day"]}
            if "criticality" in data:
                deployment["criticality"] = data["criticality"]
                record["criticality"] = data["criticality"]
            if "windows" in data:
                deployment["windows"] = list(data["windows"])
                record["windows"] = list(data["windows"])
            state["changes"].append(record)
            state["accepted_day"] = max(state["accepted_day"], data["day"])
        elif op == "token":
            day = data["day"]
            new_token = data["token"]
            if "role" in data:
                role = data["role"]
                field = "feed_token" if role == "feed" else "scanner_token"
                old_token = state[field]
                state[field] = new_token
                state["tokens"].pop(old_token, None)
                state["tokens"][new_token] = {"role": role}
                state["new_tokens"].append({"role": role, "token": new_token, "day": day})
            else:
                team_id = data["team_id"]
                old_token = state["teams"][team_id]["token"]
                state["teams"][team_id]["token"] = new_token
                state["tokens"].pop(old_token, None)
                state["tokens"][new_token] = {"role": "team", "team_id": team_id}
                state["new_tokens"].append({"team_id": team_id, "token": new_token, "day": day})
            state["token_history"].append(new_token)
            state["accepted_day"] = max(state["accepted_day"], day)
        elif op == "plan":
            state["plans"][str(data["day"])] = {
                "day": data["day"],
                "slots": data["slots"],
                "upgrades": copy.deepcopy(data["upgrades"]),
            }
            state["accepted_day"] = max(state["accepted_day"], data["day"])


def deployment_record(state: dict, deployment_id: str) -> dict:
    deployment = state["deployments"][deployment_id]
    packages = [{"package": package, "version": version}
                for package, version in sorted(deployment["packages"].items())]
    return {
        "deployment_id": deployment["deployment_id"],
        "team_id": deployment["team_id"],
        "criticality": deployment["criticality"],
        "windows": list(deployment["windows"]),
        "packages": packages,
        "last_scan_day": deployment["last_scan_day"],
    }


def advisory_record(advisory: dict) -> dict:
    return {
        "advisory_id": advisory["advisory_id"],
        "package": advisory["package"],
        "ranges": [{"introduced": item["introduced"], "fixed": item["fixed"]}
                   for item in advisory["ranges"]],
        "severity": advisory["severity"],
        "likelihood": advisory["likelihood"],
        "published_day": advisory["published_day"],
        "exploited_day": advisory["exploited_day"],
    }


def exposure_weight(state: dict, deployment_id: str, exposure: dict, day: int) -> int:
    deployment = state["deployments"][deployment_id]
    advisory = state["advisories"][exposure["advisory_id"]]
    weight = deployment["criticality"] * advisory["severity"]
    if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
        weight *= 10
    if day > exposure["fix_by"]:
        weight *= 5
    return weight


def compute_plan(store: Store, day: int, slots: int) -> list[dict]:
    if slots <= 0:
        return []
    state = store.state
    weekday = day % 7
    range_cache = {}
    penalty_cache = {}

    def range_tuples(advisory_id: str):
        cached = range_cache.get(advisory_id)
        if cached is None:
            advisory = state["advisories"][advisory_id]
            cached = []
            for item in advisory["ranges"]:
                introduced = item["introduced"]
                fixed = item["fixed"]
                cached.append((version_tuple(introduced) if introduced is not None else None,
                               version_tuple(fixed) if fixed is not None else None))
            range_cache[advisory_id] = cached
        return cached

    interval_cache = {}

    def advisory_intervals(package: str, targets: list[str], target_tuples, advisory_id: str):
        key = (package, advisory_id)
        cached = interval_cache.get(key)
        if cached is not None:
            return cached
        count = len(target_tuples)
        raw_spans = []
        for intro, fixed in range_tuples(advisory_id):
            low = 0 if intro is None else bisect.bisect_left(target_tuples, intro)
            high = count if fixed is None else bisect.bisect_left(target_tuples, fixed)
            if high > low:
                raw_spans.append((low, high))
        raw_spans.sort()
        spans = []
        for low, high in raw_spans:
            if spans and low <= spans[-1][1]:
                if high > spans[-1][1]:
                    spans[-1] = (spans[-1][0], high)
            else:
                spans.append((low, high))
        interval_cache[key] = spans
        return spans

    def package_info(package: str):
        if package in penalty_cache:
            return penalty_cache[package]
        released = state["releases"].get(package)
        if not released:
            penalty_cache[package] = None
            return None
        targets = sorted(released.keys(), key=version_tuple)
        target_tuples = [version_tuple(target) for target in targets]
        count = len(targets)
        diff = [0] * (count + 1)
        for advisory_id in store.adv_index.get(package, ()):
            advisory = state["advisories"][advisory_id]
            factor = 10 if (advisory["exploited_day"] is not None
                            and advisory["exploited_day"] <= day) else 1
            weight = advisory["severity"] * factor
            for low, high in advisory_intervals(package, targets, target_tuples, advisory_id):
                diff[low] += weight
                diff[high] -= weight
        penalties = [0] * count
        running_total = 0
        for index in range(count):
            running_total += diff[index]
            penalties[index] = running_total
        info = (targets, target_tuples, penalties)
        penalty_cache[package] = info
        return info

    candidates = []
    deployments = state["deployments"]
    for deployment_id, deployment in deployments.items():
        if weekday not in deployment["windows"]:
            continue
        open_map = store.open_index.get(deployment_id)
        if not open_map:
            continue
        by_package = {}
        for advisory_id, exposure in open_map.items():
            by_package.setdefault(exposure["package"], []).append((advisory_id, exposure))
        for package, open_list in by_package.items():
            running = deployment["packages"].get(package)
            if running is None:
                continue
            info = package_info(package)
            if info is None:
                continue
            targets, target_tuples, penalties = info
            running_tuple = version_tuple(running)
            start = bisect.bisect_right(target_tuples, running_tuple)
            count = len(targets)
            if start >= count:
                continue
            diff_open = [0] * (count + 1)
            diff_overdue = [0] * (count + 1)
            total_current_units = 0
            for advisory_id, exposure in open_list:
                advisory = state["advisories"][advisory_id]
                factor = 10 if (advisory["exploited_day"] is not None
                                and advisory["exploited_day"] <= day) else 1
                overdue = 5 if day > exposure["fix_by"] else 1
                sf = advisory["severity"] * factor
                total_current_units += sf * overdue
                spans = advisory_intervals(package, targets, target_tuples, advisory_id)
                for low, high in spans:
                    diff_open[low] += 1
                    diff_open[high] -= 1
                    if overdue != 1:
                        diff_overdue[low] += sf
                        diff_overdue[high] -= sf
            criticality = deployment["criticality"]
            total_current = criticality * total_current_units
            open_count = len(open_list)
            containing = 0
            overdue_sum = 0
            has_closer = False
            best_target = None
            best_key = None
            best_remaining_units = None
            for index in range(count):
                containing += diff_open[index]
                overdue_sum += diff_overdue[index]
                if index < start:
                    continue
                remaining_units = penalties[index] + 4 * overdue_sum
                closed_count = open_count - containing
                if closed_count > 0:
                    has_closer = True
                key = (remaining_units, -closed_count, -index)
                if best_key is None or key < best_key:
                    best_key = key
                    best_target = targets[index]
                    best_remaining_units = remaining_units
            if has_closer and best_target is not None:
                min_advisory = min(advisory_id for advisory_id, _exp in open_list)
                net = total_current - criticality * best_remaining_units
                candidates.append({
                    "deployment_id": deployment_id,
                    "package": package,
                    "version": best_target,
                    "net": net,
                    "running_tuple": running_tuple,
                    "min_advisory": min_advisory,
                })
    candidates.sort(key=lambda row: (-row["net"], row["deployment_id"],
                                     row["min_advisory"], row["package"]))
    selected = candidates[:slots]
    upgrades = [{"deployment_id": row["deployment_id"], "package": row["package"],
                 "version": row["version"]} for row in selected]
    return upgrades


def validate_snapshot(snapshot) -> dict:
    if not isinstance(snapshot, dict):
        validation_error()
    pristine = empty_state()
    if snapshot == pristine:
        return copy.deepcopy(pristine)
    expected_keys = set(pristine.keys())
    if set(snapshot.keys()) != expected_keys:
        validation_error()
    if not is_int(snapshot["accepted_day"]) or snapshot["accepted_day"] < 0:
        validation_error()
    teams = snapshot["teams"]
    if not isinstance(teams, dict):
        validation_error()
    for team_id, team in teams.items():
        if not valid_id(team_id) or not isinstance(team, dict):
            validation_error()
        if set(team.keys()) != {"team_id", "token"} or team["team_id"] != team_id:
            validation_error()
        check_nonempty_string(team["token"])
    deployments = snapshot["deployments"]
    if not isinstance(deployments, dict):
        validation_error()
    for deployment_id, deployment in deployments.items():
        if not valid_id(deployment_id) or not isinstance(deployment, dict):
            validation_error()
        expected = {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}
        if set(deployment.keys()) != expected:
            validation_error()
        if deployment["deployment_id"] != deployment_id:
            validation_error()
        if deployment["team_id"] not in teams:
            validation_error()
        check_int_range(deployment["criticality"], 1, 5)
        check_windows(deployment["windows"])
        if not isinstance(deployment["packages"], dict):
            validation_error()
        for package, version in deployment["packages"].items():
            if not valid_package(package) or not valid_version(version):
                validation_error()
        if deployment["last_scan_day"] is not None:
            check_day(deployment["last_scan_day"])
    feed_token = snapshot["feed_token"]
    scanner_token = snapshot["scanner_token"]
    ops_token = snapshot["ops_token"]
    check_nonempty_string(feed_token)
    check_nonempty_string(scanner_token)
    check_nonempty_string(ops_token)
    tokens = snapshot["tokens"]
    if not isinstance(tokens, dict):
        validation_error()
    for token, caller in tokens.items():
        check_nonempty_string(token)
        if not isinstance(caller, dict):
            validation_error()
        role = caller.get("role")
        if role in ("feed", "scanner", "ops"):
            if set(caller.keys()) != {"role"}:
                validation_error()
        elif role == "team":
            if set(caller.keys()) != {"role", "team_id"} or caller.get("team_id") not in teams:
                validation_error()
        else:
            validation_error()
    for token, caller in [(feed_token, {"role": "feed"}),
                          (scanner_token, {"role": "scanner"}),
                          (ops_token, {"role": "ops"})]:
        if tokens.get(token) != caller:
            validation_error()
    for team_id, team in teams.items():
        if tokens.get(team["token"]) != {"role": "team", "team_id": team_id}:
            validation_error()
    if len(tokens) != len(teams) + 3:
        validation_error()
    history = snapshot["token_history"]
    if not isinstance(history, list):
        validation_error()
    history_set = set()
    for token in history:
        check_nonempty_string(token)
        if token in history_set:
            validation_error()
        history_set.add(token)
    for token in tokens:
        if token not in history_set:
            validation_error()
    releases = snapshot["releases"]
    if not isinstance(releases, dict):
        validation_error()
    for package, versions in releases.items():
        if not valid_package(package) or not isinstance(versions, dict):
            validation_error()
        for version, day in versions.items():
            if not valid_version(version):
                validation_error()
            check_day(day)
    advisories = snapshot["advisories"]
    if not isinstance(advisories, dict):
        validation_error()
    for advisory_id, advisory in advisories.items():
        if not valid_id(advisory_id) or not isinstance(advisory, dict):
            validation_error()
        expected = {"advisory_id", "package", "ranges", "severity", "likelihood",
                    "published_day", "exploited_day"}
        if set(advisory.keys()) != expected or advisory["advisory_id"] != advisory_id:
            validation_error()
        if not valid_package(advisory["package"]):
            validation_error()
        validate_ranges(advisory["ranges"])
        check_int_range(advisory["severity"], 0, 100)
        check_int_range(advisory["likelihood"], 0, 1000)
        check_day(advisory["published_day"])
        if advisory["exploited_day"] is not None:
            check_day(advisory["exploited_day"])
    exposures = snapshot["exposures"]
    if not isinstance(exposures, list):
        validation_error()
    open_seen = set()
    for exposure in exposures:
        if not isinstance(exposure, dict):
            validation_error()
        expected = {"deployment_id", "advisory_id", "package", "version",
                    "opened_day", "fix_by", "closed_day"}
        if set(exposure.keys()) != expected:
            validation_error()
        if exposure["deployment_id"] not in deployments:
            validation_error()
        if exposure["advisory_id"] not in advisories:
            validation_error()
        if not valid_package(exposure["package"]) or not valid_version(exposure["version"]):
            validation_error()
        check_day(exposure["opened_day"])
        if not is_int(exposure["fix_by"]):
            validation_error()
        if exposure["closed_day"] is not None:
            check_day(exposure["closed_day"])
        else:
            pair = (exposure["deployment_id"], exposure["advisory_id"])
            if pair in open_seen:
                validation_error()
            open_seen.add(pair)
    scans = snapshot["scans"]
    if not isinstance(scans, list):
        validation_error()
    for scan in scans:
        if not isinstance(scan, dict) or set(scan.keys()) != {"deployment_id", "day", "packages"}:
            validation_error()
        if scan["deployment_id"] not in deployments:
            validation_error()
        check_day(scan["day"])
        if not isinstance(scan["packages"], list):
            validation_error()
        seen_packages = set()
        for row in scan["packages"]:
            if not isinstance(row, dict) or set(row.keys()) != {"package", "version"}:
                validation_error()
            if not valid_package(row["package"]) or not valid_version(row["version"]):
                validation_error()
            if row["package"] in seen_packages:
                validation_error()
            seen_packages.add(row["package"])
    changes = snapshot["changes"]
    if not isinstance(changes, list):
        validation_error()
    for change in changes:
        if not isinstance(change, dict):
            validation_error()
        if set(change.keys()) - {"deployment_id", "day", "criticality", "windows"}:
            validation_error()
        if "deployment_id" not in change or "day" not in change:
            validation_error()
        if change["deployment_id"] not in deployments:
            validation_error()
        check_day(change["day"])
        if "criticality" in change:
            check_int_range(change["criticality"], 1, 5)
        if "windows" in change:
            check_windows(change["windows"])
    new_tokens = snapshot["new_tokens"]
    if not isinstance(new_tokens, list):
        validation_error()
    for change in new_tokens:
        if not isinstance(change, dict):
            validation_error()
        keys = set(change.keys())
        if keys == {"role", "token", "day"}:
            if change["role"] not in ("feed", "scanner"):
                validation_error()
        elif keys == {"team_id", "token", "day"}:
            if change["team_id"] not in teams:
                validation_error()
        else:
            validation_error()
        check_nonempty_string(change["token"])
        check_day(change["day"])
    plans = snapshot["plans"]
    if not isinstance(plans, dict):
        validation_error()
    for key, plan in plans.items():
        if not isinstance(plan, dict) or set(plan.keys()) != {"day", "slots", "upgrades"}:
            validation_error()
        check_day(plan["day"])
        if key != str(plan["day"]):
            validation_error()
        check_int_range(plan["slots"], 0, 1000)
        if not isinstance(plan["upgrades"], list):
            validation_error()
        pairs = set()
        for upgrade in plan["upgrades"]:
            if not isinstance(upgrade, dict) or set(upgrade.keys()) != {
                    "deployment_id", "package", "version"}:
                validation_error()
            if upgrade["deployment_id"] not in deployments:
                validation_error()
            if not valid_package(upgrade["package"]) or not valid_version(upgrade["version"]):
                validation_error()
            pair = (upgrade["deployment_id"], upgrade["package"])
            if pair in pairs:
                validation_error()
            pairs.add(pair)
    idem = snapshot["idem"]
    if not isinstance(idem, dict):
        validation_error()
    for caller, entries in idem.items():
        if not isinstance(caller, str) or not isinstance(entries, dict):
            validation_error()
        for key, entry in entries.items():
            if not isinstance(key, str) or not isinstance(entry, dict):
                validation_error()
            if set(entry.keys()) != {"path", "body", "status", "response"}:
                validation_error()
            if not isinstance(entry["path"], str) or not is_int(entry["status"]):
                validation_error()
    return copy.deepcopy(snapshot)


def export_document_bytes(state: dict) -> bytes:
    canonical = canonical_json(state)
    checksum = hashlib.sha256(canonical).hexdigest()
    return (b'{"format":' + json.dumps(EXPORT_FORMAT).encode("utf-8")
            + b',"state":' + canonical
            + b',"checksum":"' + checksum.encode("ascii") + b'"}')


def validate_import(body: dict) -> dict:
    check_keys(body, ("format", "state", "checksum"))
    if body["format"] != EXPORT_FORMAT:
        validation_error()
    checksum = body["checksum"]
    if not isinstance(checksum, str):
        validation_error()
    state = body["state"]
    if not isinstance(state, dict):
        validation_error()
    try:
        expected = hashlib.sha256(canonical_json(state)).hexdigest()
    except Exception:
        validation_error()
    if checksum != expected:
        validation_error()
    return validate_snapshot(state)


STORE = Store(os.environ.get("DATA_DIR") and os.path.join(os.environ["DATA_DIR"], "state.log")
              or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "state.log"))


def caller_key(caller: dict) -> str:
    if caller["role"] == "team":
        return "team:" + caller["team_id"]
    return "role:" + caller["role"]


def authenticate(header_value):
    if not header_value or not header_value.startswith("Bearer "):
        raise ApiError(401, "unauthenticated")
    token = header_value[len("Bearer "):]
    info = STORE.state["tokens"].get(token)
    if info is None:
        raise ApiError(401, "unauthenticated")
    return dict(info)


def require_role(caller: dict, roles):
    if caller["role"] not in roles:
        raise ApiError(403, "forbidden")


def require_idem_key(headers) -> str:
    value = headers.get("Idempotency-Key")
    if value is None or not isinstance(value, str) or len(value) < 1 or len(value) > 200:
        raise ApiError(422, "validation_failed")
    return value


def refusal_response(status: int, code: str, message: str | None = None) -> tuple[int, dict]:
    return status, {"error": {"code": code, "message": message or code}}


def record_refusal(caller_key_value: str, key: str, path: str, body: dict,
                   status: int, code: str) -> tuple[int, dict]:
    status_code, response = refusal_response(status, code)
    record = {
        "t": "mut",
        "op": "none",
        "data": None,
        "idem": {
            "caller": caller_key_value,
            "key": key,
            "path": path,
            "body": body,
            "status": status_code,
            "response": response,
        },
    }
    STORE.append_record(record)
    STORE.state["idem"].setdefault(caller_key_value, {})[key] = {
        "path": path,
        "body": body,
        "status": status_code,
        "response": response,
    }
    return status_code, response


def record_success(caller_key_value: str, key: str, path: str, body: dict,
                   op: str, data: dict, status: int, response: dict) -> tuple[int, dict]:
    record = {
        "t": "mut",
        "op": op,
        "data": data,
        "idem": {
            "caller": caller_key_value,
            "key": key,
            "path": path,
            "body": body,
            "status": status,
            "response": response,
        },
    }
    STORE.append_record(record)
    STORE.apply_op(op, data)
    STORE.state["idem"].setdefault(caller_key_value, {})[key] = {
        "path": path,
        "body": body,
        "status": status,
        "response": response,
    }
    return status, response


def idempotency_replay(caller_key_value: str, key: str, path: str, body: dict):
    entries = STORE.state["idem"].get(caller_key_value)
    if not entries:
        return None
    existing = entries.get(key)
    if existing is None:
        return None
    if existing["path"] != path or canonical_json(existing["body"]) != canonical_json(body):
        raise ApiError(409, "idempotency_key_reuse")
    return existing


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def read_body(self) -> bytes:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return b""
        try:
            length = int(length_header)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def send_json(self, status: int, payload):
        if payload is None:
            body = b""
        elif isinstance(payload, (bytes, bytearray)):
            body = bytes(payload)
        else:
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_PATCH(self):
        self.dispatch("PATCH")

    def do_PUT(self):
        self.dispatch("PUT")

    def do_DELETE(self):
        self.dispatch("DELETE")

    def dispatch(self, method: str):
        raw = self.read_body()
        parsed = urlparse(self.path)
        path = parsed.path
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/") or "/"
        try:
            status, payload = self.route(method, path, raw, parsed.query)
        except ApiError as error:
            status, payload = refusal_response(error.status, error.code, error.message)
        except Exception as error:
            traceback.print_exc()
            status, payload = 500, {"error": {"code": "internal_error", "message": str(error)}}
        try:
            self.send_json(status, payload)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def route(self, method: str, path: str, raw: bytes, query: str):
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if method == "POST" and path == "/_test/reset":
            body = parse_json_object(raw)
            snapshot = validate_reset(body)
            with STORE.lock:
                STORE.replace_snapshot(snapshot)
            return 204, None
        if method == "POST" and path == "/_test/import":
            body = parse_json_object(raw)
            snapshot = validate_import(body)
            with STORE.lock:
                STORE.replace_snapshot(snapshot)
            return 204, None
        if method == "GET" and path == "/_test/export":
            with STORE.lock:
                document = export_document_bytes(STORE.state)
            return 200, document

        if method == "POST" and path == "/releases":
            with STORE.lock:
                return self.post_release(path, raw)
        if method == "POST" and path == "/advisories":
            with STORE.lock:
                return self.post_advisory(path, raw)
        if method == "POST" and path == "/tokens":
            with STORE.lock:
                return self.post_token(path, raw)
        if method == "POST" and path == "/plans":
            with STORE.lock:
                return self.post_plan(path, raw)
        if method == "GET" and path == "/exposures":
            with STORE.lock:
                return self.get_exposures(query)
        if method == "GET" and path == "/summary":
            with STORE.lock:
                return self.get_summary()

        match = M_EXPLOITED.fullmatch(path)
        if method == "POST" and match:
            with STORE.lock:
                return self.post_exploited(unquote(match.group(1)), path, raw)
        match = M_ADV.fullmatch(path)
        if method == "GET" and match:
            with STORE.lock:
                return self.get_advisory(unquote(match.group(1)))
        match = M_SCANS.fullmatch(path)
        if method == "POST" and match:
            with STORE.lock:
                return self.post_scan(unquote(match.group(1)), path, raw)
        match = M_CHANGES.fullmatch(path)
        if method == "POST" and match:
            with STORE.lock:
                return self.post_change(unquote(match.group(1)), path, raw)
        match = M_DEP.fullmatch(path)
        if method == "GET" and match:
            with STORE.lock:
                return self.get_deployment(unquote(match.group(1)))
        raise ApiError(404, "not_found")

    def require_body(self, raw: bytes) -> dict:
        return parse_json_object(raw)

    def prepare_idempotent(self, method_path: str, raw: bytes, caller: dict,
                           validate_fn):
        body = parse_json_object(raw)
        data = validate_fn(body)
        caller_key_value = caller_key(caller)
        key = require_idem_key(self.headers)
        existing = idempotency_replay(caller_key_value, key, method_path, body)
        if existing is not None:
            return body, data, caller_key_value, key, existing
        return body, data, caller_key_value, key, None

    def post_release(self, path: str, raw: bytes):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("feed",))
        body, data, caller_key_value, key, existing = self.prepare_idempotent(
            path, raw, caller, validate_release)
        if existing is not None:
            return existing["status"], existing["response"]
        if data["day"] < STORE.state["accepted_day"]:
            return record_refusal(caller_key_value, key, path, body, 409, "stale_time")
        package = data["package"]
        if data["version"] in STORE.state["releases"].get(package, {}):
            return record_refusal(caller_key_value, key, path, body, 409, "already_released")
        response = {"release": {"package": package, "version": data["version"], "day": data["day"]}}
        return record_success(caller_key_value, key, path, body, "release", data, 201, response)

    def post_advisory(self, path: str, raw: bytes):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("feed",))
        body, data, caller_key_value, key, existing = self.prepare_idempotent(
            path, raw, caller, validate_advisory)
        if existing is not None:
            return existing["status"], existing["response"]
        if data["day"] < STORE.state["accepted_day"]:
            return record_refusal(caller_key_value, key, path, body, 409, "stale_time")
        if data["advisory_id"] in STORE.state["advisories"]:
            return record_refusal(caller_key_value, key, path, body, 409, "already_exists")
        advisory = {
            "advisory_id": data["advisory_id"],
            "package": data["package"],
            "ranges": copy.deepcopy(data["ranges"]),
            "severity": data["severity"],
            "likelihood": data["likelihood"],
            "published_day": data["day"],
            "exploited_day": None,
        }
        response = {"advisory": advisory_record(advisory)}
        return record_success(caller_key_value, key, path, body, "advisory", data, 201, response)

    def post_exploited(self, advisory_id: str, path: str, raw: bytes):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("feed",))
        if advisory_id not in STORE.state["advisories"]:
            raise ApiError(404, "not_found")
        body = parse_json_object(raw)
        data = validate_exploited(body)
        caller_key_value = caller_key(caller)
        key = require_idem_key(self.headers)
        existing = idempotency_replay(caller_key_value, key, path, body)
        if existing is not None:
            return existing["status"], existing["response"]
        if data["day"] < STORE.state["accepted_day"]:
            return record_refusal(caller_key_value, key, path, body, 409, "stale_time")
        advisory = STORE.state["advisories"][advisory_id]
        if advisory["exploited_day"] is not None:
            return record_refusal(caller_key_value, key, path, body, 409, "already_exploited")
        apply_data = {"advisory_id": advisory_id, "day": data["day"]}
        updated = dict(advisory)
        updated["exploited_day"] = data["day"]
        response = {"advisory": advisory_record(updated)}
        return record_success(caller_key_value, key, path, body, "exploited", apply_data, 200, response)

    def post_scan(self, deployment_id: str, path: str, raw: bytes):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("scanner",))
        if deployment_id not in STORE.state["deployments"]:
            raise ApiError(404, "not_found")
        body = parse_json_object(raw)
        data = validate_scan(body)
        caller_key_value = caller_key(caller)
        key = require_idem_key(self.headers)
        existing = idempotency_replay(caller_key_value, key, path, body)
        if existing is not None:
            return existing["status"], existing["response"]
        if data["day"] < STORE.state["accepted_day"]:
            return record_refusal(caller_key_value, key, path, body, 409, "stale_time")
        releases = STORE.state["releases"]
        for package, version in data["packages"].items():
            if version not in releases.get(package, {}):
                return record_refusal(caller_key_value, key, path, body, 409, "unknown_release")
        apply_data = {
            "deployment_id": deployment_id,
            "day": data["day"],
            "packages": data["packages"],
        }
        deployment = STORE.state["deployments"][deployment_id]
        preview = {
            "deployment_id": deployment["deployment_id"],
            "team_id": deployment["team_id"],
            "criticality": deployment["criticality"],
            "windows": list(deployment["windows"]),
            "packages": data["ordered"],
            "last_scan_day": data["day"],
        }
        response = {"deployment": preview}
        return record_success(caller_key_value, key, path, body, "scan", apply_data, 200, response)

    def post_change(self, deployment_id: str, path: str, raw: bytes):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("ops",))
        if deployment_id not in STORE.state["deployments"]:
            raise ApiError(404, "not_found")
        body = parse_json_object(raw)
        data = validate_change(body)
        caller_key_value = caller_key(caller)
        key = require_idem_key(self.headers)
        existing = idempotency_replay(caller_key_value, key, path, body)
        if existing is not None:
            return existing["status"], existing["response"]
        if data["day"] < STORE.state["accepted_day"]:
            return record_refusal(caller_key_value, key, path, body, 409, "stale_time")
        apply_data = dict(data)
        apply_data["deployment_id"] = deployment_id
        deployment = STORE.state["deployments"][deployment_id]
        preview = {
            "deployment_id": deployment["deployment_id"],
            "team_id": deployment["team_id"],
            "criticality": data.get("criticality", deployment["criticality"]),
            "windows": list(data.get("windows", deployment["windows"])),
            "packages": [{"package": package, "version": version}
                         for package, version in sorted(deployment["packages"].items())],
            "last_scan_day": deployment["last_scan_day"],
        }
        response = {"deployment": preview}
        return record_success(caller_key_value, key, path, body, "change", apply_data, 200, response)

    def post_token(self, path: str, raw: bytes):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("ops",))
        body = parse_json_object(raw)
        data = validate_token_change(body)
        caller_key_value = caller_key(caller)
        key = require_idem_key(self.headers)
        existing = idempotency_replay(caller_key_value, key, path, body)
        if existing is not None:
            return existing["status"], existing["response"]
        if data["day"] < STORE.state["accepted_day"]:
            return record_refusal(caller_key_value, key, path, body, 409, "stale_time")
        if "team_id" in data:
            if data["team_id"] not in STORE.state["teams"]:
                return record_refusal(caller_key_value, key, path, body, 404, "not_found")
        if data["token"] in STORE.state["token_history"]:
            return record_refusal(caller_key_value, key, path, body, 409, "token_taken")
        if "role" in data:
            response = {"token": {"role": data["role"], "day": data["day"]}}
        else:
            response = {"token": {"team_id": data["team_id"], "day": data["day"]}}
        return record_success(caller_key_value, key, path, body, "token", data, 200, response)

    def post_plan(self, path: str, raw: bytes):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("ops",))
        body = parse_json_object(raw)
        data = validate_plan(body)
        caller_key_value = caller_key(caller)
        key = require_idem_key(self.headers)
        existing = idempotency_replay(caller_key_value, key, path, body)
        if existing is not None:
            return existing["status"], existing["response"]
        if data["day"] < STORE.state["accepted_day"]:
            return record_refusal(caller_key_value, key, path, body, 409, "stale_time")
        if str(data["day"]) in STORE.state["plans"]:
            return record_refusal(caller_key_value, key, path, body, 409, "already_planned")
        upgrades = compute_plan(STORE, data["day"], data["slots"])
        apply_data = {"day": data["day"], "slots": data["slots"], "upgrades": upgrades}
        response = {"plan": {"day": data["day"], "slots": data["slots"],
                             "upgrades": copy.deepcopy(upgrades)}}
        return record_success(caller_key_value, key, path, body, "plan", apply_data, 201, response)

    def get_advisory(self, advisory_id: str):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("ops",))
        advisory = STORE.state["advisories"].get(advisory_id)
        if advisory is None:
            raise ApiError(404, "not_found")
        return 200, {"advisory": advisory_record(advisory)}

    def get_deployment(self, deployment_id: str):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("team", "ops"))
        deployment = STORE.state["deployments"].get(deployment_id)
        if deployment is None:
            raise ApiError(404, "not_found")
        if caller["role"] == "team" and deployment["team_id"] != caller["team_id"]:
            raise ApiError(404, "not_found")
        return 200, {"deployment": deployment_record(STORE.state, deployment_id)}

    def get_exposures(self, query: str):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("team", "ops"))
        params = parse_qs(query, keep_blank_values=True)
        limit = 100
        if "limit" in params:
            raw_limit = params["limit"][0]
            if not re.fullmatch(r"-?[0-9]{1,9}", raw_limit or ""):
                validation_error()
            limit = int(raw_limit)
            if limit < 1 or limit > 500:
                validation_error()
        after_tuple = None
        if "after" in params:
            raw_after = params["after"][0]
            parts = raw_after.split("/")
            if len(parts) != 2 or not valid_id(parts[0]) or not valid_id(parts[1]):
                validation_error()
            after_tuple = (parts[0], parts[1])
        deployment_filter = None
        if "deployment_id" in params:
            raw_deployment = params["deployment_id"][0]
            deployment = STORE.state["deployments"].get(raw_deployment)
            if deployment is None:
                raise ApiError(404, "not_found")
            if caller["role"] == "team" and deployment["team_id"] != caller["team_id"]:
                raise ApiError(404, "not_found")
            deployment_filter = raw_deployment
        day = STORE.state["accepted_day"]
        entries = []
        for deployment_id, open_map in STORE.open_index.items():
            deployment = STORE.state["deployments"].get(deployment_id)
            if deployment is None:
                continue
            if caller["role"] == "team" and deployment["team_id"] != caller["team_id"]:
                continue
            if deployment_filter is not None and deployment_id != deployment_filter:
                continue
            for advisory_id, exposure in open_map.items():
                advisory = STORE.state["advisories"][advisory_id]
                row = {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "package": exposure["package"],
                    "version": exposure["version"],
                    "opened_day": exposure["opened_day"],
                    "fix_by": exposure["fix_by"],
                    "exploited": advisory["exploited_day"] is not None,
                    "overdue": day > exposure["fix_by"],
                }
                entries.append((deployment_id, advisory_id, row))
        entries.sort(key=lambda item: (item[0], item[1]))
        keys = [(item[0], item[1]) for item in entries]
        start = 0 if after_tuple is None else bisect.bisect_right(keys, after_tuple)
        subset = entries[start:start + limit]
        has_more = start + limit < len(entries)
        return 200, {"exposures": [item[2] for item in subset], "has_more": has_more}

    def get_summary(self):
        caller = authenticate(self.headers.get("Authorization"))
        require_role(caller, ("ops",))
        day = STORE.state["accepted_day"]
        open_count = 0
        overdue_count = 0
        exploited_open = 0
        risk = 0
        for deployment_id, open_map in STORE.open_index.items():
            deployment = STORE.state["deployments"].get(deployment_id)
            if deployment is None:
                continue
            for advisory_id, exposure in open_map.items():
                advisory = STORE.state["advisories"][advisory_id]
                open_count += 1
                if day > exposure["fix_by"]:
                    overdue_count += 1
                if advisory["exploited_day"] is not None:
                    exploited_open += 1
                weight = deployment["criticality"] * advisory["severity"]
                if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
                    weight *= 10
                if day > exposure["fix_by"]:
                    weight *= 5
                risk += weight
        return 200, {
            "day": day,
            "open_exposures": open_count,
            "overdue": overdue_count,
            "exploited_open": exploited_open,
            "risk": risk,
        }


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    port = int(os.environ.get("PORT", "8080"))
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
