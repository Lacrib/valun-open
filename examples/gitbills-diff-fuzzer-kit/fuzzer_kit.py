#!/usr/bin/env python3
"""Dependency-free JSONL differential fuzzing, shrinking, and GitBills evidence.

Commands execute as trusted argv arrays, never through a shell. Limits are resource
controls, not an OS sandbox. Signatures classify first typed output differences;
use a stronger predicate when a particular bug requires exact output values.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Sequence

VERSION = "1.0.0"
PROTOCOL = "gitbills-diff-evidence/1"
_MISSING = object()
UNICODE_SEEDS = ("", "\x00", "\ud800", "\udfff", "e\u0301", "\u00e9", "\u202eabc\u202c",
                 "\u2066x\u2069", "\U0001f4a9", "\U0010ffff", "\ufffe", "\r\n", "\u200d")
NUMBER_SEEDS = (0, -0.0, 1, -1, 2**53-1, 2**53, 2**53+1, -(2**53+1),
                2**63-1, 2**63, -(2**63), -(2**63)-1, 5e-324, -5e-324,
                sys.float_info.min, sys.float_info.max, 1.0000000000000002)
URL_SEEDS = ("https://example.test/", "https://example.test/%00", "https://example.test/a/../b",
             "https://example.test/%2e%2e/x", "https://user:pass@example.test/", "https://[::1]:443/",
             "https://example.test/?x=1&x=2#frag", "https://example.test/\u00e9",
             "https://example.test/\ud800", "//example.test/x", "https://example.test\\@other.test/",
             "https://example.test/%252f", "http://127.0.0.1:0/", "https://example.test/\x00")
DIFF_SEEDS = ("", "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n",
              "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -0,0 +1 @@\n+\x00\n",
              "--- a/../x\n+++ b/../x\n@@ -1 +1 @@\n-\ud800\n+\U0001f4a9\n",
              "--- a/x\r\n+++ b/x\r\n@@ -1,1 +1,1 @@\r\n-a\r\n+b\r\n",
              "--- a/x\n+++ b/x\n@@ -999999999999,0 +0,999999999999 @@\n+z\n",
              "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n\\ No newline at end of file\n")


def canonical_json(value: Any) -> str:
    """ASCII, compact JSON preserves lone surrogates and signed floating zero."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def strict_json_loads(text: str) -> Any:
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON object key")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("non-finite JSON number: " + value)

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("JSON number overflows finite float")
        return number

    return json.loads(text, object_pairs_hook=object_pairs, parse_constant=reject_constant, parse_float=finite_float)


def _positive(value: Any, name: str, integer: bool = False) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(name + " must be positive and finite")
    if integer and not isinstance(value, int):
        raise ValueError(name + " must be an integer")


class FuzzGenerator:
    """Versioned deterministic grammar and mutations retaining JSON/URL/diff structure."""
    def __init__(self, seed: int = 0, max_depth: int = 4, max_width: int = 4):
        if not isinstance(seed, int) or isinstance(seed, bool):
            raise ValueError("seed must be an integer")
        for name, value in (("max_depth", max_depth), ("max_width", max_width)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError(name + " must be a nonnegative integer")
        self.seed, self.max_depth, self.max_width = seed, max_depth, max_width
        self.random = random.Random(seed)

    def generate(self, kind: str = "json") -> Any:
        corpora = {"unicode": UNICODE_SEEDS, "number": NUMBER_SEEDS, "url": URL_SEEDS, "diff": DIFF_SEEDS}
        if kind in corpora:
            return self.random.choice(corpora[kind])
        if kind == "json":
            return self._json(0)
        if kind == "mixed":
            return self.generate(self.random.choice(("json", "unicode", "number", "url", "diff")))
        raise ValueError("unknown generation kind: " + str(kind))

    def _json(self, depth: int) -> Any:
        choices = ("atom", "unicode", "number") if depth >= self.max_depth else ("atom", "unicode", "number", "array", "object")
        kind = self.random.choice(choices)
        if kind == "atom":
            return self.random.choice((None, True, False))
        if kind in ("unicode", "number"):
            return self.generate(kind)
        width = self.random.randint(0, self.max_width)
        if kind == "array":
            return [self._json(depth + 1) for _ in range(width)]
        return {self.random.choice(("key", "__proto__", "constructor", "\x00", "\ud800", "e\u0301")) + str(i):
                self._json(depth + 1) for i in range(width)}

    def _mutate_string(self, value: str) -> str:
        if value.startswith(("--- ", "diff --git ")):
            lines = value.splitlines(keepends=True)
            eligible = [index for index, line in enumerate(lines) if line.startswith(("@@", "--- ", "+++ ", "+", "-", " "))]
            if eligible:
                index = self.random.choice(eligible)
                line = lines[index]
                if line.startswith("@@"):
                    line = re.sub(r"\d+", lambda match: str(self.random.choice((0, 1, 2**31, 2**63))), line)
                elif line.startswith(("--- ", "+++ ")):
                    line = line[:4] + self.random.choice(("a/../x", "/dev/null", "b/\ud800", "b/\x00")) + "\n"
                else:
                    line = line[:1] + self.random.choice(UNICODE_SEEDS) + line[1:]
                lines[index] = line
                return "".join(lines)
        if "://" in value or value.startswith("//"):
            scheme, separator, tail = value.partition("://")
            if not separator:
                scheme, separator, tail = "", "//", value[2:]
            host, slash, suffix = tail.partition("/")
            operation = self.random.randrange(4)
            if operation == 0:
                host = self.random.choice(("user:pass@" + host, "[::1]:65536", host + ".", host + "\x00"))
            elif operation == 1:
                suffix = self.random.choice(("../", "%2f", "%252e%252e/", "\ud800")) + suffix
                slash = "/"
            elif operation == 2:
                suffix += self.random.choice(("?x=1&x=2", "#\u202e", "?x=%00", "?x=+&x=%20"))
                slash = "/"
            else:
                scheme = self.random.choice(("http", "HTTPS", "file"))
                separator = "://"
            return scheme + separator + host + slash + suffix
        pos = self.random.randrange(len(value) + 1)
        if value and self.random.randrange(3) == 0:
            return value[:pos] + value[pos + 1:]
        return value[:pos] + self.random.choice(UNICODE_SEEDS) + value[pos:]

    def mutate(self, value: Any) -> Any:
        value = copy.deepcopy(value)
        path = self.random.choice(list(_paths(value)))
        target = _at(value, path)
        if isinstance(target, dict):
            if target and self.random.randrange(3) == 0:
                del target[self.random.choice(sorted(target))]
            else:
                target[self.random.choice(UNICODE_SEEDS)] = self.generate()
        elif isinstance(target, list):
            if target and self.random.randrange(3) == 0:
                target.insert(self.random.randrange(len(target) + 1), copy.deepcopy(self.random.choice(target)))
            elif target and self.random.randrange(2):
                del target[self.random.randrange(len(target))]
            else:
                target.insert(self.random.randrange(len(target) + 1), self.generate())
        elif isinstance(target, str):
            value = _replace(value, path, self._mutate_string(target))
        elif isinstance(target, (int, float)) and not isinstance(target, bool):
            value = _replace(value, path, self.random.choice(NUMBER_SEEDS))
        else:
            value = _replace(value, path, self.generate())
        return value

    def cases(self, count: int, kind: str = "mixed") -> list[Any]:
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("count must be a nonnegative integer")
        if kind not in ("mixed", "json", "unicode", "number", "url", "diff"):
            raise ValueError("unknown generation kind: " + str(kind))
        corpora = {"unicode": UNICODE_SEEDS, "number": NUMBER_SEEDS, "url": URL_SEEDS, "diff": DIFF_SEEDS,
                   "json": (None, True, False, [], {}, {"nested": ["\x00"]})}
        corpus = tuple(item for group in corpora.values() for item in group) if kind == "mixed" else corpora[kind]
        result = []
        for index in range(count):
            if index < len(corpus):
                result.append(copy.deepcopy(corpus[index]))
            elif result and index % 3 == 0:
                result.append(self.mutate(self.random.choice(result)))
            else:
                result.append(self.generate(kind))
        return result


@dataclass(frozen=True)
class Outcome:
    status: str = "ok"
    value: Any = None
    detail: str = ""
    returncode: int | None = None

    def to_dict(self) -> dict:
        return {"status": self.status, "value": self.value, "detail": self.detail, "returncode": self.returncode}


class CommandRunner:
    """Bounded JSONL batches; failed batches bisect to singleton cases.

    Isolation assumes each input is independent within the command process.
    Limits apply per invocation, including each isolation retry. Descendant
    termination on Windows is best effort; this is not an OS sandbox.
    """
    def __init__(self, command: Sequence[str], timeout: float = 2.0, batch_size: int = 64,
                 max_output_bytes: int = 1048576, isolate_failures: bool = True, cwd: str | None = None):
        if isinstance(command, (str, bytes)) or not command or any(not isinstance(arg, str) or "\x00" in arg for arg in command):
            raise ValueError("command must be a nonempty argv array without NUL")
        if not command[0]:
            raise ValueError("command executable cannot be empty")
        if os.name == "nt" and Path(command[0]).suffix.lower() in (".bat", ".cmd"):
            raise ValueError("Windows batch wrappers are not supported; use the native executable")
        _positive(timeout, "timeout")
        _positive(batch_size, "batch_size", True)
        _positive(max_output_bytes, "max_output_bytes", True)
        self.command, self.timeout, self.batch_size = list(command), float(timeout), batch_size
        self.max_output_bytes, self.isolate_failures, self.cwd = max_output_bytes, isolate_failures, cwd

    def run(self, values: Iterable[Any]) -> list[Outcome]:
        values = list(values)
        result = []
        for start in range(0, len(values), self.batch_size):
            result.extend(self._isolated(values[start:start + self.batch_size]))
        return result

    def _isolated(self, values: list[Any]) -> list[Outcome]:
        outcomes = self._batch(values)
        if self.isolate_failures and len(values) > 1 and any(outcome.status not in ("ok", "spawn_error") for outcome in outcomes):
            middle = len(values) // 2
            return self._isolated(values[:middle]) + self._isolated(values[middle:])
        return outcomes

    @staticmethod
    def _kill(process: subprocess.Popen) -> None:
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        elif process.poll() is None:
            taskkill = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "taskkill.exe")
            try:
                subprocess.run([taskkill, "/PID", str(process.pid), "/T", "/F"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=1.0,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if process.poll() is None:
            process.kill()
        try:
            process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass

    def _batch(self, values: list[Any]) -> list[Outcome]:
        payload = ("\n".join(canonical_json(value) for value in values) + "\n").encode("ascii")
        options = {"start_new_session": True} if os.name == "posix" else {
            "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        try:
            process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, cwd=self.cwd, shell=False, **options)
        except OSError as error:
            return [Outcome("spawn_error", detail=type(error).__name__) for _ in values]
        buffers = [bytearray(), bytearray()]
        lock = threading.Lock()
        limit_hit = threading.Event()
        readers_done = [threading.Event(), threading.Event()]
        writer_done = threading.Event()

        def read_stream(stream, index):
            try:
                while True:
                    chunk = stream.read1(8192)
                    if not chunk:
                        break
                    with lock:
                        available = self.max_output_bytes - sum(map(len, buffers))
                        buffers[index].extend(chunk[:max(0, available)])
                        if len(chunk) > available:
                            limit_hit.set()
                            break
            except (OSError, ValueError):
                pass
            finally:
                try:
                    stream.close()
                except OSError:
                    pass
                readers_done[index].set()

        def write_input():
            try:
                process.stdin.write(payload)
            except (OSError, ValueError):
                pass
            finally:
                try:
                    process.stdin.close()
                except (OSError, ValueError):
                    pass
                writer_done.set()

        threads = [threading.Thread(target=read_stream, args=(stream, index), daemon=True)
                   for index, stream in enumerate((process.stdout, process.stderr))]
        threads.append(threading.Thread(target=write_input, daemon=True))
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + self.timeout
        status = None
        while True:
            if limit_hit.is_set():
                status = "output_limit"
                break
            if process.poll() is not None and all(event.is_set() for event in readers_done) and writer_done.is_set():
                break
            if time.monotonic() >= deadline:
                status = "timeout"
                break
            time.sleep(min(0.005, max(0, deadline - time.monotonic())))
        if status is not None:
            self._kill(process)
            for thread in threads:
                thread.join(timeout=0.05)
            return [Outcome(status) for _ in values]
        returncode = process.wait()
        stderr = bytes(buffers[1]).decode("utf-8", errors="backslashreplace")[:2048]
        if returncode != 0:
            return [Outcome("process_error", detail=stderr, returncode=returncode) for _ in values]
        try:
            stdout = bytes(buffers[0]).decode("utf-8", errors="strict")
            lines = stdout.split("\n")
            if lines and lines[-1] == "":
                lines.pop()
            if len(lines) != len(values) or any(not line.strip() for line in lines):
                raise ValueError("expected exactly one nonempty JSON line per input")
            parsed = [strict_json_loads(line) for line in lines]
        except (ValueError, UnicodeError, RecursionError) as error:
            return [Outcome("protocol_error", detail=type(error).__name__ + ": " + str(error)[:200]) for _ in values]
        return [Outcome(value=value) for value in parsed]


def _type(value: Any) -> str:
    return {type(None): "null", bool: "boolean", int: "integer", float: "float", str: "string",
            list: "array", dict: "object"}.get(type(value), type(value).__name__)


def _difference(left: Any, right: Any, path: tuple = ()) -> dict | None:
    left_type, right_type = _type(left), _type(right)
    if left_type != right_type:
        return {"path": list(path), "kind": "type", "left_type": left_type, "right_type": right_type}
    if isinstance(left, dict):
        if set(left) != set(right):
            return {"path": list(path), "kind": "object_keys", "left_only": sorted(set(left)-set(right)),
                    "right_only": sorted(set(right)-set(left))}
        for key in sorted(left):
            result = _difference(left[key], right[key], path + (key,))
            if result:
                return result
        return None
    if isinstance(left, list):
        if len(left) != len(right):
            return {"path": list(path), "kind": "array_length", "direction": "left_shorter" if len(left) < len(right) else "right_shorter"}
        for index, (a, b) in enumerate(zip(left, right)):
            result = _difference(a, b, path + (index,))
            if result:
                return result
        return None
    if canonical_json(left) == canonical_json(right):
        return None
    return {"path": list(path), "kind": "value", "left_type": left_type, "right_type": right_type}


def divergence_signature(left: Outcome, right: Outcome) -> str | None:
    """First typed path difference or status/code difference; leaf values excluded.

    Matching infrastructure failures are inconclusive: inspect .healthy as well.
    Signed zero differs, as do bool/int/float. Stderr and timing are not identity.
    """
    if left.status == right.status == "ok":
        difference = _difference(left.value, right.value)
        return canonical_json(difference) if difference is not None else None
    a, b = [left.status, left.returncode], [right.status, right.returncode]
    return None if a == b else canonical_json({"kind": "outcome", "left": a, "right": b})


@dataclass(frozen=True)
class Comparison:
    value: Any
    left: Outcome
    right: Outcome

    @property
    def signature(self) -> str | None:
        return divergence_signature(self.left, self.right)

    @property
    def diverged(self) -> bool:
        return self.signature is not None

    @property
    def healthy(self) -> bool:
        return self.left.status == self.right.status == "ok"


class DifferentialRunner:
    def __init__(self, left: CommandRunner, right: CommandRunner):
        self.left, self.right = left, right

    def compare(self, values: Iterable[Any]) -> list[Comparison]:
        values = list(values)
        a, b = self.left.run(values), self.right.run(values)
        if len(a) != len(values) or len(b) != len(values):
            raise ValueError("runner returned incorrect outcome count")
        return [Comparison(copy.deepcopy(value), left, right) for value, left, right in zip(values, a, b)]


def _paths(value: Any, path: tuple = ()):
    yield path
    if isinstance(value, dict):
        for key in sorted(value):
            yield from _paths(value[key], path + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _paths(child, path + (index,))


def _at(value: Any, path: tuple) -> Any:
    for key in path:
        value = value[key]
    return value


def _replace(value: Any, path: tuple, replacement: Any) -> Any:
    if not path:
        return copy.deepcopy(replacement)
    result = copy.deepcopy(value)
    _at(result, path[:-1])[path[-1]] = copy.deepcopy(replacement)
    return result


def _chunks(length: int):
    width = length
    while width >= 1:
        for start in range(0, length, width):
            yield start, min(length, start + width)
        if width == 1:
            break
        width = (width + 1) // 2


def _local_reductions(value: Any):
    yield None
    if isinstance(value, dict):
        yield {}
        keys = sorted(value)
        yield from (value[key] for key in keys)
        yield from keys
        for start, stop in _chunks(len(keys)):
            removed = set(keys[start:stop])
            yield {key: item for key, item in value.items() if key not in removed}
        for key in keys:
            for shorter in ("", key[:1]):
                if shorter != key and shorter not in value:
                    yield {shorter if item == key else item: child for item, child in value.items()}
    elif isinstance(value, list):
        yield []
        yield from value
        for start, stop in _chunks(len(value)):
            yield value[:start] + value[stop:]
    elif isinstance(value, str):
        yield ""
        lines = value.splitlines(keepends=True)
        if len(lines) > 1:
            for start, stop in _chunks(len(lines)):
                yield "".join(lines[:start] + lines[stop:])
        for start, stop in _chunks(len(value)):
            yield value[:start] + value[stop:]
        for index, char in enumerate(value):
            for replacement in ("\x00", "0", "a", " "):
                if replacement != char:
                    yield value[:index] + replacement + value[index+1:]
    elif isinstance(value, bool):
        yield False
    elif isinstance(value, (int, float)):
        yield 0
        yield 0.0
        yield -0.0
        yield 1
        yield -1
        yield from NUMBER_SEEDS
        if isinstance(value, int):
            yield (abs(value) // 2) * (-1 if value < 0 else 1)
            yield value - 1 if value > 0 else value + 1
        elif math.isfinite(value):
            yield value / 2
            yield math.trunc(value)


def _rank(value: Any) -> tuple:
    encoded = canonical_json(value)
    return len(encoded), encoded


def reduction_candidates(value: Any):
    """Strictly descending finite neighborhood used for the local-minimum claim."""
    current_rank = _rank(value)
    seen = set()
    for path in _paths(value):
        for replacement in _local_reductions(_at(value, path)):
            candidate = _replace(value, path, replacement)
            rank = _rank(candidate)
            if rank < current_rank and rank[1] not in seen:
                seen.add(rank[1])
                yield candidate


@dataclass(frozen=True)
class ShrinkResult:
    value: Any
    signature: Any
    calls: int
    complete: bool
    original_bytes: int
    minimized_bytes: int

    def to_dict(self) -> dict:
        return {"value": self.value, "signature": self.signature, "calls": self.calls,
                "complete": self.complete, "original_bytes": self.original_bytes,
                "minimized_bytes": self.minimized_bytes,
                "minimality": "1-minimal within reduction_candidates" if self.complete else "budget exhausted; best found"}


def shrink_counterexample(value: Any, predicate: Callable[[Any], Any], *, signature: Any = None,
                          max_calls: int = 2000, time_budget: float = 10.0) -> ShrinkResult:
    """Preserve exact predicate-signature equality without mutating caller input.

    Complete means no single supported reduction preserves identity, not globally
    shortest. Calls include two baseline checks and a final replay when budget
    allows. In-flight predicates can exceed the wall deadline; give them timeouts.
    Repeated checks catch common nondeterminism, not every possible flaky oracle.
    """
    _positive(max_calls, "max_calls", True)
    _positive(time_budget, "time_budget")
    value = copy.deepcopy(value)
    original_bytes = len(canonical_json(value))
    deadline = time.monotonic() + time_budget
    initial = predicate(copy.deepcopy(value))
    calls = 1
    if initial is None or initial is False:
        raise ValueError("input does not reproduce a divergence")
    if signature is None:
        signature = copy.deepcopy(initial)
    elif canonical_json(initial) != canonical_json(signature):
        raise ValueError("initial divergence does not match requested signature")
    signature = copy.deepcopy(signature)
    identity = canonical_json(signature)

    def summary(complete):
        return ShrinkResult(copy.deepcopy(value), copy.deepcopy(signature), calls, complete, original_bytes, len(canonical_json(value)))

    if calls >= max_calls or time.monotonic() >= deadline:
        return summary(False)
    repeated = predicate(copy.deepcopy(value))
    calls += 1
    if canonical_json(repeated) != identity:
        raise ValueError("unstable baseline divergence signature")
    cache = {canonical_json(value): identity}
    complete = False
    exhausted = False
    while not exhausted:
        changed = False
        for candidate in reduction_candidates(value):
            if time.monotonic() >= deadline:
                exhausted = True
                break
            key = canonical_json(candidate)
            if key in cache:
                observed = cache[key]
            else:
                # Reserve one call for final replay even when search exhausts its budget.
                if calls >= max_calls - 1:
                    exhausted = True
                    break
                result = predicate(copy.deepcopy(candidate))
                calls += 1
                observed = canonical_json(result)
                cache[key] = observed
            if observed == identity:
                value = candidate
                changed = True
                break
        if not changed and not exhausted:
            complete = True
            break
    if calls < max_calls and time.monotonic() < deadline:
        final = predicate(copy.deepcopy(value))
        calls += 1
        if canonical_json(final) != identity:
            raise ValueError("final replay changed divergence signature")
    else:
        complete = False
    return summary(complete)


def self_check_audit(patch_text: str) -> dict:
    """Invoke the real offline SDK audit; never fabricate an audit envelope."""
    source = Path(__file__).resolve().parent.parent.parent / "python" / "src"
    inserted = str(source) not in sys.path and source.is_dir()
    previous_bytecode = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        if inserted:
            sys.path.insert(0, str(source))
        try:
            from valun.gh import audit_pull_request
        except ImportError:
            return {"status": "unavailable", "reason": "valun SDK is not installed and repository python/src was not found"}
        return audit_pull_request(diff_text=patch_text)
    finally:
        if inserted:
            sys.path.remove(str(source))
        sys.dont_write_bytecode = previous_bytecode


def _regression_source(value: Any, left_command: list[str], right_command: list[str], signature: str,
                       timeout: float, cwd: str) -> str:
    # Generate constants separately so case text cannot collide with template tokens.
    constants = "\n".join((
        "KIT_PATH = " + ascii(str(Path(__file__).resolve())),
        "CASE_JSON = " + ascii(canonical_json(value)),
        "LEFT = " + ascii(left_command), "RIGHT = " + ascii(right_command),
        "SIGNATURE = " + ascii(signature), "TIMEOUT = " + repr(timeout),
        "WORKING_DIRECTORY = " + ascii(cwd),
    )) + "\n"
    return '''"""Parity regression; --reproduce checks the saved divergence instead."""
''' + constants + '''import importlib.util
import json
import os
import sys
import unittest

KIT = os.environ.get("FUZZER_KIT", KIT_PATH)
spec = importlib.util.spec_from_file_location("gitbills_fuzzer_kit", KIT)
kit = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = kit
spec.loader.exec_module(kit)
CASE = json.loads(CASE_JSON)
REPRODUCE = "--reproduce" in sys.argv
if REPRODUCE:
    sys.argv.remove("--reproduce")


class CounterexampleRegression(unittest.TestCase):
    def test_counterexample(self):
        left = kit.CommandRunner(LEFT, timeout=TIMEOUT, batch_size=1, cwd=WORKING_DIRECTORY)
        right = kit.CommandRunner(RIGHT, timeout=TIMEOUT, batch_size=1, cwd=WORKING_DIRECTORY)
        result = kit.DifferentialRunner(left, right).compare([CASE])[0]
        if REPRODUCE:
            self.assertEqual(result.signature, SIGNATURE)
        else:
            self.assertTrue(result.healthy, (result.left, result.right))
            self.assertIsNone(result.signature, "implementations disagree on the saved counterexample")


if __name__ == "__main__":
    unittest.main()
'''


def build_evidence_packet(value: Any, left_command: Sequence[str], right_command: Sequence[str], *, seed: int = 0,
                          signature: str | None = None, timeout: float = 2.0, batch_size: int = 64,
                          shrink: ShrinkResult | None = None, original_value: Any = _MISSING,
                          case_index: int | None = None, cwd: str | None = None,
                          generation: dict | None = None) -> dict:
    if shrink is not None:
        if canonical_json(shrink.value) != canonical_json(value):
            raise ValueError("shrink result value does not match evidence case")
        if shrink.minimized_bytes != len(canonical_json(value)):
            raise ValueError("shrink minimized byte count does not match evidence case")
        if original_value is not _MISSING and shrink.original_bytes != len(canonical_json(original_value)):
            raise ValueError("shrink original byte count does not match original case")
    cwd = str(Path(cwd or os.getcwd()).resolve())
    left = CommandRunner(left_command, timeout=timeout, batch_size=batch_size, cwd=cwd)
    right = CommandRunner(right_command, timeout=timeout, batch_size=batch_size, cwd=cwd)
    runner = DifferentialRunner(left, right)
    observed = runner.compare([value])[0]
    if not observed.diverged:
        raise ValueError("evidence case does not reproduce a divergence")
    if signature is not None and observed.signature != signature:
        raise ValueError("evidence replay changed divergence signature")
    signature = observed.signature
    regression = _regression_source(value, left.command, right.command, signature, timeout, cwd)
    lines = regression.splitlines()
    patch = "diff --git a/tests/test_counterexample.py b/tests/test_counterexample.py\nnew file mode 100644\n--- /dev/null\n+++ b/tests/test_counterexample.py\n@@ -0,0 +1," + str(len(lines)) + " @@\n" + "".join("+" + line + "\n" for line in lines)
    check = self_check_audit(patch)
    encoded = canonical_json(value)
    packet = {"protocol": PROTOCOL, "kit_version": VERSION, "python_version": sys.version.split()[0],
              "seed": seed, "case_index": case_index, "case": copy.deepcopy(value),
              "case_sha256": hashlib.sha256(encoded.encode("ascii")).hexdigest(), "signature": signature,
              "left_command": left.command, "right_command": right.command, "cwd": cwd,
              "timeout": timeout, "batch_size": batch_size,
              "generation": copy.deepcopy(generation),
              "observed": {"left": observed.left.to_dict(), "right": observed.right.to_dict()},
              "shrink": shrink.to_dict() if shrink is not None else None,
              "regression_test": regression, "patch": patch, "self_check": check}
    if original_value is not _MISSING:
        original = runner.compare([original_value])[0]
        packet["original"] = {"case": copy.deepcopy(original_value), "signature": original.signature,
                              "left": original.left.to_dict(), "right": original.right.to_dict()}
        if original.signature != signature:
            raise ValueError("original and minimized divergence signatures differ")
    status = check.get("verdict", check.get("status", "unknown"))
    packet["pr_description"] = ("## Differential counterexample\n\n"
        "Seed `" + str(seed) + "`; case index `" + str(case_index) + "`; kit `" + VERSION + "`.\n\n"
        "Minimal input (one-line ASCII JSON):\n\n```json\n" + encoded + "\n```\n\n"
        "Signature:\n\n```json\n" + signature + "\n```\n\n"
        "Replay with `python test_counterexample.py --reproduce`; run `python test_counterexample.py` "
        "for the parity regression (fails before the fix, passes after agreement). "
        "Set `FUZZER_KIT` to the kit path when moving this packet. Commands and working directory are in `evidence.json`.\n\n"
        "Local offline patch self-check: `" + status + "`. This static audit does not prove correctness or independent verification.\n\n"
        + ("Shrink: " + str(shrink.original_bytes) + " to " + str(shrink.minimized_bytes) + " ASCII JSON bytes; "
           + ("1-minimal within the documented reduction grammar." if shrink.complete else "budget exhausted; best candidate found.") + "\n" if shrink else ""))
    return packet


def write_evidence_packet(packet: dict, directory: str | Path) -> dict:
    directory = Path(directory)
    documents = {"counterexample.json": canonical_json(packet["case"]) + "\n",
                 "evidence.json": canonical_json(packet) + "\n", "test_counterexample.py": packet["regression_test"],
                 "pr-description.md": packet["pr_description"], "self-check.json": canonical_json(packet["self_check"]) + "\n"}
    if any((directory / name).exists() for name in documents):
        raise FileExistsError("evidence destination already contains packet files")
    directory.mkdir(parents=True, exist_ok=True)
    for name, contents in documents.items():
        with (directory / name).open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(contents)
    return {name: str(directory / name) for name in documents}


def _command(text: str) -> list[str]:
    try:
        value = strict_json_loads(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("invalid JSON argv: " + str(error)) from error
    if not isinstance(value, list) or not value or any(not isinstance(item, str) for item in value):
        raise argparse.ArgumentTypeError("command must be a JSON argv array")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="mode", required=True)
    for mode in ("fuzz", "replay", "demo"):
        child = commands.add_parser(mode)
        if mode != "demo":
            child.add_argument("--left", type=_command, required=mode != "replay")
            child.add_argument("--right", type=_command, required=mode != "replay")
        child.add_argument("--timeout", type=float, default=None if mode == "replay" else 2.0)
        child.add_argument("--batch-size", type=int, default=None if mode == "replay" else 64)
        if mode == "replay":
            child.add_argument("--case", required=True)
            child.add_argument("--signature", help="expected saved signature string")
            child.add_argument("--raw-case", action="store_true", help="treat input as a JSON value even if it resembles evidence")
        else:
            child.add_argument("--out", required=True)
            child.add_argument("--seed", type=int, default=0)
            child.add_argument("--max-shrink-calls", type=int, default=2000)
            child.add_argument("--shrink-seconds", type=float, default=30.0)
        if mode == "fuzz":
            child.add_argument("--count", type=int, default=1000)
            child.add_argument("--kind", choices=("mixed", "json", "unicode", "number", "url", "diff"), default="mixed")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        cwd = None
        if args.mode == "demo":
            oracle = str(Path(__file__).with_name("sample_oracle.py"))
            args.left, args.right = [sys.executable, "-B", oracle, "reference"], [sys.executable, "-B", oracle, "buggy"]
            values = [{"noise": ["padding" * 300, {"irrelevant": list(range(50))}],
                       "payload": {"deep": ["a" * 2600 + "\x00" + "z" * 2600]}}]
        elif args.mode == "replay":
            value = strict_json_loads(Path(args.case).read_text(encoding="utf-8"))
            packet_keys = {"signature", "left_command", "right_command", "timeout", "batch_size", "cwd", "case", "case_sha256"}
            if not args.raw_case and isinstance(value, dict) and value.get("protocol") == PROTOCOL and packet_keys <= value.keys():
                packet = value
                args.signature = args.signature or packet["signature"]
                args.left, args.right = args.left or packet["left_command"], args.right or packet["right_command"]
                args.timeout = packet["timeout"] if args.timeout is None else args.timeout
                args.batch_size = packet["batch_size"] if args.batch_size is None else args.batch_size
                cwd = packet["cwd"]
                value = packet["case"]
                if hashlib.sha256(canonical_json(value).encode("ascii")).hexdigest() != packet["case_sha256"]:
                    raise ValueError("evidence case hash does not match")
            if args.left is None or args.right is None:
                raise ValueError("plain case replay requires --left and --right argv arrays")
            args.timeout = 2.0 if args.timeout is None else args.timeout
            args.batch_size = 64 if args.batch_size is None else args.batch_size
            values = [value]
        else:
            values = FuzzGenerator(args.seed).cases(args.count, args.kind)
        runner = DifferentialRunner(CommandRunner(args.left, timeout=args.timeout, batch_size=args.batch_size, cwd=cwd),
                                    CommandRunner(args.right, timeout=args.timeout, batch_size=args.batch_size, cwd=cwd))
        results = runner.compare(values)
        differences = [(index, result) for index, result in enumerate(results) if result.diverged]
        unhealthy = sum(not result.healthy for result in results)
        if args.mode == "replay":
            result = results[0]
            matches = result.signature is not None and (args.signature is None or result.signature == args.signature)
            print(canonical_json({"reproduced": matches, "signature": result.signature, "healthy": result.healthy,
                                  "left": result.left.to_dict(), "right": result.right.to_dict()}))
            return 0 if matches else 2 if not result.healthy else 1
        if not differences:
            print(canonical_json({"cases": len(values), "divergences": 0, "inconclusive": unhealthy, "seed": args.seed}))
            return 2 if unhealthy or args.mode == "demo" else 0
        index, result = differences[0]
        shrunk = shrink_counterexample(result.value, lambda value: runner.compare([value])[0].signature,
                                        signature=result.signature, max_calls=args.max_shrink_calls,
                                        time_budget=args.shrink_seconds)
        packet = build_evidence_packet(shrunk.value, args.left, args.right, seed=args.seed, signature=result.signature,
                                       timeout=args.timeout, batch_size=args.batch_size, shrink=shrunk,
                                       original_value=result.value, case_index=index,
                                       generation={"mode": args.mode, "kind": getattr(args, "kind", "demo"),
                                                   "count": len(values)})
        paths = write_evidence_packet(packet, args.out)
        print(canonical_json({"cases": len(values), "divergences": len(differences), "inconclusive": unhealthy,
                              "seed": args.seed, "minimized": shrunk.to_dict(), "files": paths}))
        return 0 if args.mode == "demo" else 1
    except (ValueError, OSError, RecursionError, KeyError, TypeError) as error:
        print(canonical_json({"error": type(error).__name__, "message": str(error)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
