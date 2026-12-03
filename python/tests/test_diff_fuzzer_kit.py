"""Offline, dependency-free regression coverage for the differential fuzzer kit.

Run with: python -B -m unittest discover -s python/tests -p test_diff_fuzzer_kit.py -v
Subprocess tests use installed Python and Node; no network or generated files.
"""
from __future__ import annotations

import copy
import contextlib
import io
import hashlib
import threading
import importlib.util
import json
import math
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
KIT_DIR = ROOT / "examples" / "gitbills-diff-fuzzer-kit"
sys.path.insert(0, str(ROOT / "python" / "src"))
SPEC = importlib.util.spec_from_file_location("gitbills_diff_fuzzer_kit_tests", KIT_DIR / "fuzzer_kit.py")
kit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = kit
SPEC.loader.exec_module(kit)
NODE = shutil.which("node")


def py_command(source):
    return [sys.executable, "-I", "-B", "-c", source]


def echo_command(expression="v"):
    return py_command(
        "import json,sys\n"
        "for line in sys.stdin:\n"
        " v=json.loads(line)\n"
        f" print(json.dumps({expression},ensure_ascii=True,allow_nan=False))\n"
    )


def ok(value):
    return kit.Outcome(status="ok", value=value)


def leaves(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from leaves(child)
    elif isinstance(value, list):
        for child in value:
            yield from leaves(child)
    else:
        yield value


class JsonWireTests(unittest.TestCase):
    def test_canonical_json_sorts_object_keys(self):
        self.assertEqual(kit.canonical_json({"z": 1, "a": 2}), '{"a":2,"z":1}')

    def test_canonical_json_is_one_ascii_line(self):
        text = kit.canonical_json({"value": "a\n\x00\ud800|\udfff\U0001f680"})
        self.assertTrue(text.isascii())
        self.assertNotIn("\n", text)
        self.assertEqual(kit.strict_json_loads(text), {"value": "a\n\x00\ud800|\udfff\U0001f680"})

    def test_canonical_json_preserves_signed_zero(self):
        self.assertEqual(kit.canonical_json(-0.0), "-0.0")
        self.assertEqual(math.copysign(1, kit.strict_json_loads("-0.0")), -1)

    def test_large_integer_is_not_rounded_in_python_wire(self):
        self.assertEqual(kit.strict_json_loads(kit.canonical_json(2**63 + 1)), 2**63 + 1)

    def test_subnormal_survives_wire(self):
        value = float.fromhex("0x0.0000000000001p-1022")
        self.assertEqual(kit.strict_json_loads(kit.canonical_json(value)), value)

    def test_bool_and_int_have_different_wire_values(self):
        self.assertNotEqual(kit.canonical_json(True), kit.canonical_json(1))

    def test_canonical_rejects_nonfinite_numbers(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value), self.assertRaises((ValueError, TypeError)):
                kit.canonical_json(value)

    def test_strict_parser_rejects_nonfinite_extensions(self):
        for text in ("NaN", "Infinity", "-Infinity", '[0,NaN]', '{"n":Infinity}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                kit.strict_json_loads(text)

    def test_strict_parser_rejects_duplicate_keys(self):
        for text in ('{"x":1,"x":2}', '{"a":{"x":1,"x":2}}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                kit.strict_json_loads(text)

    def test_strict_parser_rejects_multiple_values(self):
        with self.assertRaises(ValueError):
            kit.strict_json_loads("{} []")

    def test_canonical_json_does_not_mutate_input(self):
        value = {"z": [1, {"a": "\ud800"}], "a": -0.0}
        before = copy.deepcopy(value)
        kit.canonical_json(value)
        self.assertEqual(value, before)


class GeneratorTests(unittest.TestCase):
    def test_same_seed_replays_mixed_corpus(self):
        a = kit.FuzzGenerator(seed=612).cases(120)
        b = kit.FuzzGenerator(seed=612).cases(120)
        self.assertEqual(kit.canonical_json(a), kit.canonical_json(b))

    def test_different_seeds_produce_different_corpora(self):
        self.assertNotEqual(kit.FuzzGenerator(seed=1).cases(80), kit.FuzzGenerator(seed=2).cases(80))

    def test_generator_does_not_advance_global_random(self):
        before = random.getstate()
        kit.FuzzGenerator(seed=1).cases(40)
        self.assertEqual(random.getstate(), before)

    def test_empty_corpus(self):
        self.assertEqual(kit.FuzzGenerator(seed=1).cases(0), [])

    def test_case_count_is_exact(self):
        self.assertEqual(len(kit.FuzzGenerator(seed=1).cases(73)), 73)

    def test_json_generated_values_round_trip_strict_wire(self):
        for value in kit.FuzzGenerator(seed=418).cases(150, kind="json"):
            text = kit.canonical_json(value)
            self.assertEqual(kit.canonical_json(kit.strict_json_loads(text)), text)

    def test_unicode_corpus_contains_lone_surrogates(self):
        corpus = "".join(kit.FuzzGenerator(seed=91).cases(500, kind="unicode"))
        self.assertTrue(any(0xD800 <= ord(c) <= 0xDFFF for c in corpus))

    def test_unicode_corpus_contains_combining_marks(self):
        corpus = "".join(kit.FuzzGenerator(seed=91).cases(500, kind="unicode"))
        self.assertTrue(any(0x0300 <= ord(c) <= 0x036F for c in corpus))

    def test_unicode_corpus_contains_bidi_controls(self):
        corpus = "".join(kit.FuzzGenerator(seed=91).cases(500, kind="unicode"))
        self.assertTrue(any(0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069 for c in corpus))

    def test_unicode_corpus_contains_nul_and_astral(self):
        corpus = "".join(kit.FuzzGenerator(seed=91).cases(500, kind="unicode"))
        self.assertIn("\0", corpus)
        self.assertTrue(any(ord(c) > 0xFFFF for c in corpus))

    def test_numeric_corpus_contains_precision_boundaries(self):
        corpus = kit.FuzzGenerator(seed=22).cases(1000, kind="number")
        for boundary in (2**53 - 1, 2**53, 2**53 + 1, 2**63):
            self.assertIn(boundary, corpus)

    def test_numeric_corpus_contains_signed_zero_and_subnormal(self):
        corpus = kit.FuzzGenerator(seed=22).cases(1000, kind="number")
        self.assertTrue(any(isinstance(n, float) and n == 0 and math.copysign(1, n) < 0 for n in corpus))
        self.assertTrue(any(isinstance(n, float) and 0 < abs(n) < sys.float_info.min for n in corpus))

    def test_numeric_corpus_is_finite(self):
        for number in kit.FuzzGenerator(seed=23).cases(500, kind="number"):
            self.assertIsInstance(number, (int, float))
            if isinstance(number, float):
                self.assertTrue(math.isfinite(number))

    def test_url_grammar_emits_scheme_and_components(self):
        urls = kit.FuzzGenerator(seed=71).cases(100, kind="url")
        self.assertTrue(all(isinstance(url, str) for url in urls))
        self.assertTrue(any("://" in url for url in urls))
        self.assertTrue(any("?" in url or "#" in url or "%" in url for url in urls))

    def test_diff_grammar_emits_file_headers_and_hunks(self):
        diffs = kit.FuzzGenerator(seed=72).cases(100, kind="diff")
        self.assertTrue(all(isinstance(diff, str) for diff in diffs))
        self.assertTrue(any("--- " in diff and "+++ " in diff and "@@ " in diff for diff in diffs))

    def test_structure_mutation_leaves_original_unchanged(self):
        value = {"nested": [{"value": [1, 2, 3]}], "text": "abcdefgh"}
        before = copy.deepcopy(value)
        gen = kit.FuzzGenerator(seed=10)
        for _ in range(50):
            gen.mutate(value)
        self.assertEqual(value, before)

    def test_structure_mutation_deterministic(self):
        value = {"nested": [1, 2, "x"], "other": True}
        a = kit.FuzzGenerator(seed=19)
        b = kit.FuzzGenerator(seed=19)
        self.assertEqual([a.mutate(value) for _ in range(30)], [b.mutate(value) for _ in range(30)])

    def test_mutations_remain_json_serializable(self):
        gen = kit.FuzzGenerator(seed=29)
        values = [None, True, -0.0, 2**63, "\ud800\0", [], {}, {"x": [1, "y"]}]
        for value in values:
            for _ in range(10):
                mutated = gen.mutate(value)
                self.assertEqual(kit.canonical_json(kit.strict_json_loads(kit.canonical_json(mutated))), kit.canonical_json(mutated))


class SignatureTests(unittest.TestCase):
    def test_identical_values_have_no_divergence(self):
        self.assertIsNone(kit.divergence_signature(ok({"a": [1, "x"]}), ok({"a": [1, "x"]})))

    def test_bool_is_distinct_from_integer(self):
        self.assertIsNotNone(kit.divergence_signature(ok(True), ok(1)))

    def test_signed_zero_is_distinct(self):
        self.assertIsNotNone(kit.divergence_signature(ok(-0.0), ok(0.0)))

    def test_integer_is_distinct_from_float(self):
        self.assertIsNotNone(kit.divergence_signature(ok(1), ok(1.0)))

    def test_object_order_is_not_a_divergence(self):
        self.assertIsNone(kit.divergence_signature(ok({"a": 1, "b": 2}), ok({"b": 2, "a": 1})))

    def test_missing_member_is_divergence(self):
        self.assertIsNotNone(kit.divergence_signature(ok({"a": 1}), ok({})))

    def test_signature_preserves_difference_path(self):
        a = kit.divergence_signature(ok({"a": 1, "b": 1}), ok({"a": 2, "b": 1}))
        b = kit.divergence_signature(ok({"a": 1, "b": 1}), ok({"a": 1, "b": 2}))
        self.assertNotEqual(a, b)

    def test_signature_excludes_transient_diagnostics(self):
        a = kit.divergence_signature(kit.Outcome("timeout", detail="0.10 seconds"), ok(1))
        b = kit.divergence_signature(kit.Outcome("timeout", detail="0.14 seconds"), ok(1))
        self.assertEqual(a, b)

    def test_signature_distinguishes_failure_status(self):
        a = kit.divergence_signature(kit.Outcome("timeout"), ok(1))
        b = kit.divergence_signature(kit.Outcome("protocol_error"), ok(1))
        self.assertNotEqual(a, b)

    def test_comparison_has_exact_input_and_outcomes(self):
        comparison = kit.Comparison({"input": 1}, ok(1), ok(2))
        self.assertTrue(comparison.diverged)
        self.assertIsNotNone(comparison.signature)
        self.assertEqual(comparison.value, {"input": 1})


class ProcessRunnerTests(unittest.TestCase):
    def run_echo(self, values, **kwargs):
        return kit.CommandRunner(echo_command(), **kwargs).run(values)

    def test_python_jsonl_batch_round_trip(self):
        values = [None, True, 12, "text", [1, 2], {"a": "b"}]
        results = self.run_echo(values, batch_size=3)
        self.assertEqual([result.status for result in results], ["ok"] * len(values))
        self.assertEqual([result.value for result in results], values)

    def test_python_surrogate_nul_astral_round_trip(self):
        values = ["\ud800", "\udfff", "\0", "e\u0301\u202e\U0001f680"]
        self.assertEqual([r.value for r in self.run_echo(values)], values)

    def test_python_numeric_edge_round_trip(self):
        values = [-0.0, 2**53 - 1, 2**53 + 1, 2**63, 5e-324]
        self.assertEqual([kit.canonical_json(r.value) for r in self.run_echo(values)], [kit.canonical_json(v) for v in values])

    def test_empty_run_spawns_no_process(self):
        runner = kit.CommandRunner(["definitely-not-a-real-command-gitbills"])
        self.assertEqual(runner.run([]), [])

    def test_runner_does_not_mutate_inputs(self):
        values = [{"x": [1, 2]}, "\ud800"]
        before = copy.deepcopy(values)
        self.run_echo(values)
        self.assertEqual(values, before)

    def test_batch_process_state_is_reset(self):
        source = "import json,sys\ni=0\nfor line in sys.stdin:\n json.loads(line)\n print(i)\n i+=1\n"
        results = kit.CommandRunner(py_command(source), batch_size=2).run([1, 2, 3, 4, 5])
        self.assertEqual([r.value for r in results], [0, 1, 0, 1, 0])

    def test_non_json_stdout_is_protocol_failure(self):
        results = kit.CommandRunner(py_command("print('not JSON')"), isolate_failures=False).run([1])
        self.assertEqual(results[0].status, "protocol_error")

    def test_nonfinite_stdout_is_protocol_failure(self):
        results = kit.CommandRunner(py_command("print('NaN')"), isolate_failures=False).run([1])
        self.assertEqual(results[0].status, "protocol_error")

    def test_duplicate_stdout_members_are_protocol_failure(self):
        command = py_command("print('{\"x\":1,\"x\":2}')")
        self.assertEqual(kit.CommandRunner(command, isolate_failures=False).run([1])[0].status, "protocol_error")

    def test_missing_output_is_protocol_failure(self):
        results = kit.CommandRunner(py_command("print('1')"), isolate_failures=False).run([1, 2])
        self.assertEqual([r.status for r in results], ["protocol_error", "protocol_error"])

    def test_extra_output_is_protocol_failure(self):
        results = kit.CommandRunner(py_command("print('1\\n2')"), isolate_failures=False).run([1])
        self.assertEqual(results[0].status, "protocol_error")

    def test_nonzero_exit_is_process_failure(self):
        result = kit.CommandRunner(py_command("import sys; print('1'); sys.exit(7)")).run([1])[0]
        self.assertEqual(result.status, "process_error")
        self.assertEqual(result.returncode, 7)

    def test_missing_executable_is_spawn_failure(self):
        result = kit.CommandRunner(["definitely-not-a-real-command-gitbills"]).run([1])[0]
        self.assertEqual(result.status, "spawn_error")

    def test_timeout_returns_promptly(self):
        started = time.monotonic()
        result = kit.CommandRunner(py_command("import time; time.sleep(10)"), timeout=0.15).run([1])[0]
        self.assertEqual(result.status, "timeout")
        self.assertLess(time.monotonic() - started, 5)

    def test_output_limit_is_reported(self):
        result = kit.CommandRunner(py_command("print('\"' + 'x'*10000 + '\"')"), max_output_bytes=128).run([1])[0]
        self.assertEqual(result.status, "output_limit")

    def test_failure_isolation_recovers_unaffected_inputs(self):
        source = "import json,sys\nfor line in sys.stdin:\n v=json.loads(line)\n if v == 'bad': sys.exit(3)\n print(json.dumps(v))\n"
        values = [1, 2, "bad", 4]
        results = kit.CommandRunner(py_command(source), batch_size=4).run(values)
        self.assertEqual([r.status for r in results], ["ok", "ok", "process_error", "ok"])
        self.assertEqual([r.value for r in results if r.status == "ok"], [1, 2, 4])

    def test_command_arguments_preserve_spaces_and_shell_characters(self):
        token = "spaces ; & | $(not-a-shell)"
        source = "import json,sys\nfor line in sys.stdin: print(json.dumps(sys.argv[1]))\n"
        result = kit.CommandRunner(py_command(source) + [token]).run([0])[0]
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value, token)

    def test_stderr_does_not_poison_valid_stdout(self):
        source = "import json,sys\nfor line in sys.stdin:\n print('diagnostic',file=sys.stderr)\n print(json.dumps(json.loads(line)))\n"
        result = kit.CommandRunner(py_command(source)).run([{"a": 1}])[0]
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.value, {"a": 1})

    @unittest.skipUnless(NODE, "Node is optional; installed Node exercises this integration")
    def test_node_jsonl_unicode_round_trip(self):
        source = "require('readline').createInterface({input:process.stdin}).on('line',s=>console.log(JSON.stringify(JSON.parse(s))));"
        values = ["\ud800", "\udfff", "\0", "\U0001f680", {"a": [True, None]}]
        results = kit.CommandRunner([NODE, "-e", source]).run(values)
        self.assertEqual([r.status for r in results], ["ok"] * len(values))
        self.assertEqual([r.value for r in results], values)

    @unittest.skipUnless(NODE, "Node is optional; installed Node exercises this integration")
    def test_python_node_precision_divergence_is_detected(self):
        source = "require('readline').createInterface({input:process.stdin}).on('line',s=>console.log(JSON.stringify(JSON.parse(s))));"
        runner = kit.DifferentialRunner(kit.CommandRunner(echo_command()), kit.CommandRunner([NODE, "-e", source]))
        comparisons = runner.compare([2**53 - 1, 2**53 + 1])
        self.assertEqual([r.diverged for r in comparisons], [False, True])

    def test_differential_runner_includes_agreements(self):
        runner = kit.DifferentialRunner(kit.CommandRunner(echo_command()), kit.CommandRunner(echo_command("v+1")))
        results = runner.compare([1, 2, 3])
        self.assertEqual(len(results), 3)
        self.assertEqual([r.value for r in results], [1, 2, 3])
        self.assertTrue(all(r.diverged for r in results))


class ShrinkerTests(unittest.TestCase):
    @staticmethod
    def contains_x(value):
        return "contains-x" if any(isinstance(v, str) and "x" in v for v in leaves(value)) else None

    def test_large_nested_counterexample_becomes_one_character(self):
        value = {"noise": "n" * 6000, "nested": [{"payload": "a" * 400 + "x" + "b" * 400}], "extra": list(range(80))}
        result = kit.shrink_counterexample(value, self.contains_x)
        self.assertGreater(result.original_bytes, 5000)
        self.assertEqual(result.value, "x")
        self.assertEqual(result.signature, "contains-x")
        self.assertEqual(result.minimized_bytes, 3)

    def test_shrinker_does_not_mutate_original(self):
        value = {"nested": ["aaaaaxaaaaa"], "discard": [1, 2, 3]}
        before = copy.deepcopy(value)
        kit.shrink_counterexample(value, self.contains_x)
        self.assertEqual(value, before)

    def test_shrinker_preserves_exact_failure_signature(self):
        def predicate(value):
            if not isinstance(value, str):
                return None
            if "x" in value:
                return "original-failure"
            return "different-failure" if value == "" else None
        result = kit.shrink_counterexample("a" * 200 + "x" + "a" * 200, predicate)
        self.assertEqual(result.signature, "original-failure")
        self.assertEqual(result.value, "x")
        self.assertEqual(predicate(result.value), result.signature)

    def test_explicit_signature_is_honored(self):
        result = kit.shrink_counterexample("prefixxsuffix", self.contains_x, signature="contains-x")
        self.assertEqual(result.value, "x")

    def test_bool_predicate_supported(self):
        result = kit.shrink_counterexample("aaaaxaaa", lambda value: isinstance(value, str) and "x" in value)
        self.assertEqual(result.value, "x")
        self.assertIs(result.signature, True)

    def test_list_removes_irrelevant_elements(self):
        def predicate(value):
            return "list-marker" if isinstance(value, list) and "x" in value else None
        result = kit.shrink_counterexample([0, 1, 2, "x", 4, 5], predicate)
        self.assertEqual(result.value, ["x"])

    def test_object_removes_irrelevant_keys(self):
        def predicate(value):
            return "object-marker" if isinstance(value, dict) and value.get("required") == "x" else None
        result = kit.shrink_counterexample({"junk": [1, 2, 3], "required": "x", "other": 80}, predicate)
        self.assertEqual(result.value, {"required": "x"})

    def test_nested_value_can_be_promoted(self):
        result = kit.shrink_counterexample([[[{"deep": "x"}]]], self.contains_x)
        self.assertEqual(result.value, "x")

    def test_unicode_marker_survives_string_shrinking(self):
        def predicate(value):
            return "surrogate" if isinstance(value, str) and "\ud800" in value else None
        result = kit.shrink_counterexample("noise" * 80 + "\ud800" + "noise" * 80, predicate)
        self.assertEqual(result.value, "\ud800")
        self.assertTrue(kit.canonical_json(result.value).isascii())

    def test_multiline_marker_becomes_one_line_wire(self):
        result = kit.shrink_counterexample("\n" * 100 + "x" + "\n" * 100, self.contains_x)
        self.assertEqual(kit.canonical_json(result.value), '"x"')

    def test_numeric_counterexample_reduces(self):
        result = kit.shrink_counterexample(1000000, lambda value: "positive" if type(value) is int and value > 0 else None)
        self.assertEqual(result.value, 1)

    def test_negative_numeric_counterexample_reduces(self):
        result = kit.shrink_counterexample(-1000000, lambda value: "negative" if type(value) is int and value < 0 else None)
        self.assertEqual(result.value, -1)

    def test_bool_is_not_shrunk_into_integer(self):
        result = kit.shrink_counterexample(True, lambda value: "bool" if value is True else None)
        self.assertIs(result.value, True)

    def test_signed_zero_failure_stays_negative(self):
        def predicate(value):
            return "minus-zero" if type(value) is float and value == 0 and math.copysign(1, value) < 0 else None
        result = kit.shrink_counterexample(-0.0, predicate)
        self.assertEqual(math.copysign(1, result.value), -1)

    def test_shrinking_is_deterministic(self):
        value = {"a": ["noisexnoise", "other"], "b": 999}
        a = kit.shrink_counterexample(value, self.contains_x)
        b = kit.shrink_counterexample(value, self.contains_x)
        self.assertEqual(kit.canonical_json(a.value), kit.canonical_json(b.value))
        self.assertEqual(a.calls, b.calls)

    def test_call_budget_is_never_exceeded(self):
        calls = []
        def predicate(value):
            calls.append(copy.deepcopy(value))
            return self.contains_x(value)
        result = kit.shrink_counterexample("noise" * 100 + "x" + "noise" * 100, predicate, max_calls=5)
        self.assertLessEqual(len(calls), 5)
        self.assertEqual(result.calls, len(calls))
        self.assertEqual(predicate(result.value), "contains-x")
        self.assertFalse(result.complete)

    def test_original_and_minimized_byte_sizes_are_recomputed(self):
        value = {"junk": "a" * 100, "marker": "x"}
        result = kit.shrink_counterexample(value, self.contains_x)
        self.assertEqual(result.original_bytes, len(kit.canonical_json(value).encode("ascii")))
        self.assertEqual(result.minimized_bytes, len(kit.canonical_json(result.value).encode("ascii")))



class BoundaryAndResourceTests(unittest.TestCase):
    def test_strict_parser_rejects_numeric_overflow(self):
        for text in ("1e10000", "-1e10000", '{"x":[1e10000]}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                kit.strict_json_loads(text)

    def test_generator_rejects_unknown_kind(self):
        with self.assertRaises(ValueError):
            kit.FuzzGenerator().generate("unknown")

    def test_generator_rejects_negative_count(self):
        with self.assertRaises(ValueError):
            kit.FuzzGenerator().cases(-1)

    def test_generator_rejects_negative_depth(self):
        with self.assertRaises(ValueError):
            kit.FuzzGenerator(max_depth=-1)

    def test_runner_rejects_invalid_timeouts(self):
        for timeout in (0, -1, float("inf"), float("nan")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                kit.CommandRunner(echo_command(), timeout=timeout)

    def test_runner_rejects_invalid_batch_sizes(self):
        for batch in (0, -1, 1.5, True):
            with self.subTest(batch=batch), self.assertRaises(ValueError):
                kit.CommandRunner(echo_command(), batch_size=batch)

    def test_runner_rejects_invalid_output_caps(self):
        for limit in (0, -1, 1.5, True):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                kit.CommandRunner(echo_command(), max_output_bytes=limit)

    def test_invalid_utf8_stdout_is_protocol_error(self):
        result = kit.CommandRunner(py_command("import sys; sys.stdout.buffer.write(b'\\xff\\n')")).run([1])[0]
        self.assertEqual(result.status, "protocol_error")

    def test_numeric_overflow_stdout_is_protocol_error(self):
        result = kit.CommandRunner(py_command("print('1e10000')")).run([1])[0]
        self.assertEqual(result.status, "protocol_error")

    def test_child_early_exit_does_not_leave_stdin_writer(self):
        before = {thread.ident for thread in threading.enumerate()}
        runner = kit.CommandRunner(py_command("import sys; sys.exit(4)"), timeout=1)
        result = runner.run(["x" * 1000000])[0]
        self.assertEqual(result.status, "process_error")
        self.assertEqual(result.returncode, 4)
        self.assertEqual({thread.ident for thread in threading.enumerate()} - before, set())

    def test_partial_stdout_does_not_mask_timeout(self):
        source = "import sys,time; print('1',flush=True); time.sleep(5)"
        result = kit.CommandRunner(py_command(source), timeout=0.15).run([1])[0]
        self.assertEqual(result.status, "timeout")

    def test_timeout_cleans_up_reader_threads(self):
        before = {thread.ident for thread in threading.enumerate()}
        result = kit.CommandRunner(py_command("import time; time.sleep(5)"), timeout=0.15).run([1])[0]
        self.assertEqual(result.status, "timeout")
        self.assertEqual({thread.ident for thread in threading.enumerate()} - before, set())

    def test_stdout_flood_is_killed_at_resource_cap(self):
        source = "import sys\nwhile True:\n sys.stdout.write('x'*4096)\n sys.stdout.flush()\n"
        before = {thread.ident for thread in threading.enumerate()}
        started = time.monotonic()
        result = kit.CommandRunner(py_command(source), timeout=2, max_output_bytes=8192).run([1])[0]
        self.assertEqual(result.status, "output_limit")
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual({thread.ident for thread in threading.enumerate()} - before, set())

    def test_flushed_output_above_cap_is_detected_before_timeout(self):
        source = "import sys,time; print('x'*1000,flush=True); time.sleep(5)"
        started = time.monotonic()
        result = kit.CommandRunner(py_command(source), timeout=1, max_output_bytes=64).run([1])[0]
        self.assertEqual(result.status, "output_limit")
        self.assertLess(time.monotonic() - started, 2)

    def test_stderr_flood_is_killed_at_resource_cap(self):
        source = "import sys\nwhile True:\n sys.stderr.write('x'*4096)\n sys.stderr.flush()\n"
        result = kit.CommandRunner(py_command(source), timeout=2, max_output_bytes=8192).run([1])[0]
        self.assertEqual(result.status, "output_limit")

    def test_same_crash_has_no_differential_signature(self):
        left = kit.Outcome("process_error", detail="first run", returncode=3)
        right = kit.Outcome("process_error", detail="second run", returncode=3)
        self.assertIsNone(kit.divergence_signature(left, right))

    def test_distinct_exit_codes_have_distinct_signatures(self):
        a = kit.divergence_signature(kit.Outcome("process_error", returncode=3), ok(0))
        b = kit.divergence_signature(kit.Outcome("process_error", returncode=4), ok(0))
        self.assertNotEqual(a, b)

    def test_shrinker_rejects_nonfailure(self):
        with self.assertRaises(ValueError):
            kit.shrink_counterexample("input", lambda value: None)

    def test_shrinker_rejects_wrong_saved_signature(self):
        with self.assertRaises(ValueError):
            kit.shrink_counterexample("x", lambda value: "actual", signature="different")

    def test_shrinker_rejects_unstable_baseline(self):
        calls = []
        def predicate(value):
            calls.append(value)
            return "odd" if len(calls) % 2 else "even"
        with self.assertRaises(ValueError):
            kit.shrink_counterexample("abc", predicate)

    def test_one_call_budget_returns_honest_incomplete_result(self):
        calls = []
        def predicate(value):
            calls.append(value)
            return "failure"
        result = kit.shrink_counterexample({"long": "input"}, predicate, max_calls=1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result.calls, 1)
        self.assertFalse(result.complete)

    def test_shrinker_rejects_invalid_budget(self):
        for budget in (0, -1):
            with self.subTest(budget=budget), self.assertRaises(ValueError):
                kit.shrink_counterexample("x", lambda value: "failure", max_calls=budget)

    def test_shrinker_rejects_invalid_time_budget(self):
        for duration in (0, -1, float("inf"), float("nan")):
            with self.subTest(duration=duration), self.assertRaises(ValueError):
                kit.shrink_counterexample("x", lambda value: "failure", time_budget=duration)


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.case = {"payload": "\0\ud800", "literal": "TIMEOUT LEFT_COMMAND RIGHT_COMMAND CASE_JSON"}
        cls.left = echo_command("False")
        cls.right = echo_command("True")
        cls.packet = kit.build_evidence_packet(cls.case, cls.left, cls.right, seed=9411)

    def regression_namespace(self):
        namespace = {"__name__": "saved_counterexample_test", "__file__": str(KIT_DIR / "test_counterexample.py")}
        exec(compile(self.packet["regression_test"], "<generated-regression>", "exec"), namespace)
        return namespace

    def run_regression(self, *, reproduce=False, fixed=False):
        namespace = self.regression_namespace()
        namespace["REPRODUCE"] = reproduce
        if fixed:
            namespace["RIGHT"] = namespace["LEFT"]
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(namespace["CounterexampleRegression"])
        result = unittest.TestResult()
        suite.run(result)
        return result

    def test_packet_has_reproducible_seed_case_and_protocol(self):
        self.assertEqual(self.packet["protocol"], "gitbills-diff-evidence/1")
        self.assertEqual(self.packet["seed"], 9411)
        self.assertEqual(self.packet["case"], self.case)

    def test_case_hash_matches_canonical_ascii_bytes(self):
        digest = hashlib.sha256(kit.canonical_json(self.case).encode("ascii")).hexdigest()
        self.assertEqual(self.packet["case_sha256"], digest)

    def test_packet_is_strict_ascii_json_serializable(self):
        wire = kit.canonical_json(self.packet)
        self.assertTrue(wire.isascii())
        self.assertNotIn("\n", wire)
        self.assertEqual(kit.canonical_json(kit.strict_json_loads(wire)), wire)

    def test_commands_saved_exactly(self):
        self.assertEqual(self.packet["left_command"], self.left)
        self.assertEqual(self.packet["right_command"], self.right)

    def test_packet_build_leaves_case_and_commands_unchanged(self):
        case, left, right = copy.deepcopy(self.case), list(self.left), list(self.right)
        kit.build_evidence_packet(case, left, right, seed=9411)
        self.assertEqual(case, self.case)
        self.assertEqual(left, self.left)
        self.assertEqual(right, self.right)

    def test_packet_replay_fields_are_deterministic(self):
        again = kit.build_evidence_packet(self.case, self.left, self.right, seed=9411)
        for field in ("seed", "case", "case_sha256", "signature", "regression_test", "patch", "self_check"):
            with self.subTest(field=field):
                self.assertEqual(again[field], self.packet[field])

    def test_generated_source_preserves_literal_template_tokens(self):
        namespace = self.regression_namespace()
        self.assertEqual(namespace["CASE"], self.case)

    def test_generated_regression_fails_while_bug_exists(self):
        result = self.run_regression()
        self.assertGreater(result.testsRun, 0)
        self.assertFalse(result.wasSuccessful())
        self.assertFalse(result.errors)
        self.assertEqual(len(result.failures), 1)

    def test_generated_regression_passes_when_fixed(self):
        result = self.run_regression(fixed=True)
        self.assertGreater(result.testsRun, 0)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)

    def test_generated_reproduction_accepts_original_signature(self):
        result = self.run_regression(reproduce=True)
        self.assertGreater(result.testsRun, 0)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)

    def test_generated_reproduction_rejects_disappeared_bug(self):
        result = self.run_regression(reproduce=True, fixed=True)
        self.assertFalse(result.wasSuccessful())
        self.assertFalse(result.errors)
        self.assertEqual(len(result.failures), 1)

    def test_generated_regression_runs_from_python_c(self):
        run = subprocess.run(py_command(self.packet["regression_test"]) + ["--reproduce"],
                             capture_output=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_pr_description_contains_seed_and_signature(self):
        self.assertIn("9411", self.packet["pr_description"])
        self.assertIn(self.packet["signature"], self.packet["pr_description"])

    def test_evidence_rejects_signature_drift(self):
        with self.assertRaises(ValueError):
            kit.build_evidence_packet(self.case, self.left, self.right, signature="wrong-signature")

    def test_evidence_rejects_stateful_batch_only_failure(self):
        source = "import sys,json\ni=0\nfor line in sys.stdin:\n json.loads(line)\n print(i)\n i+=1\n"
        left, right = echo_command("0"), py_command(source)
        comparisons = kit.DifferentialRunner(kit.CommandRunner(left), kit.CommandRunner(right)).compare([None, None])
        self.assertTrue(comparisons[1].diverged)
        with self.assertRaises(ValueError):
            kit.build_evidence_packet(None, left, right, signature=comparisons[1].signature)

    def test_self_check_is_genuine_valun_audit(self):
        from valun import harness
        report = self.packet["self_check"]
        self.assertEqual(report["protocol"], "valun-gh-pr-audit/1")
        self.assertEqual(report["verdict"], "clean")
        self.assertTrue(harness.verify_harness_result(report["patch_audit"])["ok"])

    def test_self_check_matches_independent_recomputation(self):
        from valun import gh
        report = gh.audit_pull_request(diff_text=self.packet["patch"])
        self.assertEqual(self.packet["self_check"], report)

    def test_tampered_nested_audit_fails_verification(self):
        from valun import harness
        audit = copy.deepcopy(self.packet["self_check"]["patch_audit"])
        audit["verdict"] = "flagged"
        self.assertFalse(harness.verify_harness_result(audit)["ok"])


class SampleOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("gitbills_diff_sample_test", KIT_DIR / "sample_oracle.py")
        cls.sample = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.sample)

    def test_reference_accepts_nul_free_json(self):
        for value in (None, True, -0.0, 2**63, "\ud800", "\U0001f680", {"x": [1, 2]}):
            with self.subTest(value=repr(value)):
                self.assertEqual(self.sample.evaluate(value), {"accepted": True})

    def test_reference_rejects_nested_nul_value(self):
        self.assertEqual(self.sample.evaluate({"nested": [[{"payload": "a\0z"}]]}), {"accepted": False})

    def test_reference_rejects_nul_object_key(self):
        self.assertEqual(self.sample.evaluate({"a\0z": "innocent"}), {"accepted": False})

    def test_buggy_oracle_reproduces_nul_bug(self):
        self.assertEqual(self.sample.evaluate("\0", mode="buggy"), {"accepted": True})

    def test_sample_python_commands_reproduce_divergence(self):
        left = kit.CommandRunner([sys.executable, "-B", str(KIT_DIR / "sample_oracle.py"), "reference"])
        right = kit.CommandRunner([sys.executable, "-B", str(KIT_DIR / "sample_oracle.py"), "buggy"])
        results = kit.DifferentialRunner(left, right).compare(["safe", "\0", {"deep": ["a\0"]}])
        self.assertEqual([result.diverged for result in results], [False, True, True])

    @unittest.skipUnless(NODE, "Node is optional; installed Node exercises this integration")
    def test_sample_python_node_reference_agree_on_unicode_and_nested_data(self):
        left = kit.CommandRunner([sys.executable, "-B", str(KIT_DIR / "sample_oracle.py"), "reference"])
        right = kit.CommandRunner([NODE, "-e", self.sample.NODE_SOURCE, "sample_oracle", "reference"])
        values = ["\ud800", "\U0001f680", "\0", {"nested": ["a\0"]}, {"a\0": 1}, 2**63]
        results = kit.DifferentialRunner(left, right).compare(values)
        self.assertTrue(all(result.left.status == result.right.status == "ok" for result in results))
        self.assertFalse(any(result.diverged for result in results))

    @unittest.skipUnless(NODE, "Node is optional; installed Node exercises this integration")
    def test_sample_node_bug_reproduces_reference_difference(self):
        left = kit.CommandRunner([NODE, "-e", self.sample.NODE_SOURCE, "sample_oracle", "reference"])
        right = kit.CommandRunner([NODE, "-e", self.sample.NODE_SOURCE, "sample_oracle", "buggy"])
        results = kit.DifferentialRunner(left, right).compare(["safe", "\0"])
        self.assertEqual([result.diverged for result in results], [False, True])

    def test_sample_node_source_cli_matches_export(self):
        run = subprocess.run([sys.executable, "-B", str(KIT_DIR / "sample_oracle.py"), "node-source"],
                             capture_output=True, timeout=5)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.decode("utf-8").splitlines(), self.sample.NODE_SOURCE.splitlines())

    def test_sample_invalid_input_reports_process_failure(self):
        for payload in (b"NaN\n", b"{\n", b"\n"):
            with self.subTest(payload=payload):
                run = subprocess.run([sys.executable, "-B", str(KIT_DIR / "sample_oracle.py")],
                                     input=payload, capture_output=True, timeout=5)
                self.assertEqual(run.returncode, 2)
                self.assertTrue(run.stderr)


class ReviewRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.left = echo_command("False")
        cls.right = echo_command("True")

    def replay_value(self, value, *, raw=False):
        argv = ["replay", "--case", "in-memory-case.json",
                "--left", kit.canonical_json(echo_command()),
                "--right", kit.canonical_json(echo_command("0"))]
        if raw:
            argv.append("--raw-case")
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(kit.Path, "read_text", return_value=kit.canonical_json(value)), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = kit.main(argv)
        self.assertEqual(errors.getvalue(), "")
        return code, kit.strict_json_loads(output.getvalue())

    def test_original_json_null_is_recorded(self):
        packet = kit.build_evidence_packet("x", self.left, self.right, original_value=None)
        self.assertIn("original", packet)
        self.assertIsNone(packet["original"]["case"])
        self.assertEqual(packet["original"]["signature"], packet["signature"])
        self.assertEqual(packet["original"]["left"]["value"], False)
        self.assertEqual(packet["original"]["right"]["value"], True)

    def test_omitted_original_is_distinct_from_json_null(self):
        packet = kit.build_evidence_packet("x", self.left, self.right)
        self.assertNotIn("original", packet)

    def test_generation_metadata_is_retained_without_aliasing(self):
        generation = {"mode": "fuzz", "kind": "unicode", "count": 7, "details": ["stable"]}
        packet = kit.build_evidence_packet("x", self.left, self.right, generation=generation)
        self.assertEqual(packet["generation"], generation)
        generation["details"].append("later mutation")
        self.assertEqual(packet["generation"]["details"], ["stable"])

    def test_fuzz_cli_records_kind_count_seed_in_written_packet(self):
        argv = ["fuzz", "--left", kit.canonical_json(self.left),
                "--right", kit.canonical_json(self.right), "--kind", "unicode",
                "--count", "7", "--seed", "29", "--max-shrink-calls", "1",
                "--out", "unused-in-memory-evidence"]
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(kit, "write_evidence_packet", return_value={}) as writer, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = kit.main(argv)
        self.assertEqual(code, 1)
        self.assertEqual(errors.getvalue(), "")
        writer.assert_called_once()
        packet = writer.call_args.args[0]
        self.assertEqual(packet["generation"], {"mode": "fuzz", "kind": "unicode", "count": 7})
        self.assertEqual(packet["seed"], 29)
        self.assertEqual(kit.strict_json_loads(output.getvalue())["cases"], 7)

    def test_protocol_named_object_replays_as_ordinary_json(self):
        value = {"protocol": kit.PROTOCOL}
        code, report = self.replay_value(value)
        self.assertEqual(code, 0)
        self.assertTrue(report["reproduced"])
        self.assertEqual(report["left"]["value"], value)

    def test_incomplete_packet_shaped_object_replays_as_ordinary_json(self):
        value = {"protocol": kit.PROTOCOL, "signature": "ordinary field", "case": {"nested": True}}
        code, report = self.replay_value(value)
        self.assertEqual(code, 0)
        self.assertEqual(report["left"]["value"], value)

    def test_raw_case_flag_preserves_complete_packet_shaped_object(self):
        value = {"protocol": kit.PROTOCOL, "signature": "ordinary field",
                 "left_command": ["must-not-run"], "right_command": ["must-not-run"],
                 "timeout": -1, "batch_size": 0, "cwd": "must-not-be-used",
                 "case": {"nested": True}, "case_sha256": "ordinary user data"}
        code, report = self.replay_value(value, raw=True)
        self.assertEqual(code, 0)
        self.assertTrue(report["reproduced"])
        self.assertEqual(report["left"]["value"], value)

    def test_shrinking_custom_signature_does_not_alias_predicate_state(self):
        signature = {"failure": ["same-category"]}
        result = kit.shrink_counterexample("input", lambda value: signature, max_calls=1)
        signature["failure"].append("later")
        self.assertEqual(result.signature, {"failure": ["same-category"]})

    def test_shrinking_custom_signature_does_not_alias_caller_signature(self):
        requested = {"failure": ["same-category"]}
        result = kit.shrink_counterexample("input", lambda value: {"failure": ["same-category"]},
                                          signature=requested, max_calls=1)
        result.signature["failure"].append("later")
        self.assertEqual(requested, {"failure": ["same-category"]})

    def test_dictionary_insertion_order_does_not_change_shrink_trace(self):
        first = {"z": "x" * 50, "a": "prefixxsuffix"}
        second = {"a": "prefixxsuffix", "z": "x" * 50}
        traces = []
        for value in (first, second):
            trace = []
            def predicate(candidate):
                trace.append(kit.canonical_json(candidate))
                return ShrinkerTests.contains_x(candidate)
            result = kit.shrink_counterexample(value, predicate)
            self.assertEqual(result.value, "x")
            traces.append(trace)
        self.assertEqual(traces[0], traces[1])

    def test_evidence_rejects_shrink_metadata_for_other_case(self):
        shrink = kit.shrink_counterexample("x", ShrinkerTests.contains_x)
        with self.assertRaises(ValueError):
            kit.build_evidence_packet("other-case", self.left, self.right, shrink=shrink)

    def test_evidence_rejects_incorrect_minimized_byte_count(self):
        shrink = kit.ShrinkResult("x", "custom", 1, False, 3, 999)
        with self.assertRaises(ValueError):
            kit.build_evidence_packet("x", self.left, self.right, shrink=shrink)

    def test_evidence_rejects_incorrect_original_null_byte_count(self):
        shrink = kit.ShrinkResult("x", "custom", 1, False, 999, 3)
        with self.assertRaises(ValueError):
            kit.build_evidence_packet("x", self.left, self.right, shrink=shrink, original_value=None)

    def test_valid_custom_shrink_signature_remains_supported(self):
        shrink = kit.ShrinkResult("x", {"custom": "stronger-signature"}, 1, False, 4, 3)
        packet = kit.build_evidence_packet("x", self.left, self.right, shrink=shrink, original_value=None)
        self.assertEqual(packet["shrink"]["signature"], {"custom": "stronger-signature"})
        self.assertIsNone(packet["original"]["case"])

if __name__ == "__main__":
    unittest.main()
