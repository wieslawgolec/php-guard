#!/usr/bin/env python3
"""Unit tests for guard-notifier.py — parsing, hit classification and the
LOG/BLOCK function filters.  No network, no log files: the notifier is
loaded as a module (its filename contains a dash, so import goes through
importlib) and the pure functions are exercised directly.

Run:  python3 tests/test_notifier_unit.py
"""

import importlib.util
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
NOTIFIER = os.path.join(HERE, "..", "guard-notifier.py")

_WEBHOOK = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc"


def load_notifier(**env):
    """Load guard-notifier.py as a module with the given environment
    overrides applied (the module reads its configuration at import time),
    restoring the caller's environment afterwards."""
    saved = dict(os.environ)
    try:
        os.environ.update(env)
        spec = importlib.util.spec_from_file_location("guard_notifier_%d"
                                                      % len(saved), NOTIFIER)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        os.environ.clear()
        os.environ.update(saved)


def make_event(mod, action="LOG", rule="", func="exec"):
    return mod.Event(ts="t", pid="1", rid="r", ip="-", host="-", uri="/",
                     method="GET", ua="-", func=func, args="", file="f",
                     line="1", action=action, rule=rule)


class TestVersion(unittest.TestCase):
    def test_version_is_dev_or_a_release_string(self):
        mod = load_notifier()
        # Repo checkout: literal placeholder → "(dev)".  Packaged copy:
        # guard.c's GUARD_VERSION, e.g. "0.0.4-alpha".
        self.assertTrue(re.fullmatch(r"\(dev\)|[0-9][0-9A-Za-z.+~-]*",
                                     mod.NOTIFIER_VERSION),
                         "unexpected NOTIFIER_VERSION: %r" % mod.NOTIFIER_VERSION)


class TestFuncFilters(unittest.TestCase):
    def setUp(self):
        self.mod = load_notifier(
            WECOM_URL_BLOCK=_WEBHOOK,
            WECOM_URL_LOG=_WEBHOOK,
            MIN_ACTION="LOG",
            LOG_FUNC_FILTER="exec, EXECX, system",
            BLOCK_FUNC_FILTER="eval",
        )

    def test_unknown_entries_are_ignored(self):
        # EXECX is not a function the extension hooks — dropped, case-folded.
        self.assertEqual(self.mod.LOG_FUNCS, {"exec", "system"})

    def test_log_route_honours_filter(self):
        self.assertIsNotNone(self.mod.route(make_event(self.mod, func="EXEC")))
        self.assertIsNone(self.mod.route(make_event(self.mod, func="putenv")))

    def test_block_route_honours_filter(self):
        self.assertIsNotNone(
            self.mod.route(make_event(self.mod, action="BLOCK", func="eval")))
        self.assertIsNone(
            self.mod.route(make_event(self.mod, action="BLOCK", func="exec")))

    def test_all_invalid_entries_degrade_to_all(self):
        # Zero valid entries must mean "unfiltered" — the filters narrow a
        # channel but can never silence it.
        mod = load_notifier(WECOM_URL_BLOCK=_WEBHOOK, WECOM_URL_LOG=_WEBHOOK,
                            MIN_ACTION="LOG", LOG_FUNC_FILTER="banana")
        self.assertEqual(mod.LOG_FUNCS, set())
        self.assertIsNotNone(mod.route(make_event(mod, func="putenv")))

    def test_empty_filter_is_unfiltered(self):
        mod = load_notifier(WECOM_URL_BLOCK=_WEBHOOK, WECOM_URL_LOG=_WEBHOOK,
                            MIN_ACTION="LOG")
        self.assertEqual(mod.LOG_FUNCS, set())
        self.assertIsNotNone(mod.route(make_event(mod, func="putenv")))


class TestHitClassification(unittest.TestCase):
    def setUp(self):
        self.mod = load_notifier(
            WECOM_URL_BLOCK=_WEBHOOK,
            WECOM_URL_LOG=_WEBHOOK,
            MIN_ACTION="LOG",
        )

    def test_block_lines_are_blacklist(self):
        self.assertEqual(self.mod.hit_of(
            make_event(self.mod, action="BLOCK", rule="^rm")), "blacklist")

    def test_whitelist_marker(self):
        self.assertEqual(self.mod.hit_of(
            make_event(self.mod, rule="(whitelist)")), "whitelist")

    def test_rule_match_is_blacklist(self):
        for rule in ("^rm", "(no_rules)", "(include_indicator:/tmp/)"):
            self.assertEqual(self.mod.hit_of(
                make_event(self.mod, rule=rule)), "blacklist", rule)

    def test_no_match_is_none(self):
        self.assertEqual(self.mod.hit_of(make_event(self.mod)), "none")

    def test_hit_filter_routes_only_matching_hits(self):
        mod = load_notifier(WECOM_URL_LOG=_WEBHOOK, MIN_ACTION="LOG",
                            LOG_HIT_FILTER="blacklist, banana")
        self.assertEqual(mod.LOG_HITS, {"blacklist"})
        self.assertIsNotNone(mod.route(make_event(mod, rule="^rm")))
        self.assertIsNone(mod.route(make_event(mod, rule="(whitelist)")))
        self.assertIsNone(mod.route(make_event(mod)))

    def test_invalid_hit_filter_degrades_to_all(self):
        mod = load_notifier(WECOM_URL_LOG=_WEBHOOK, MIN_ACTION="LOG",
                            LOG_HIT_FILTER="banana")
        self.assertEqual(mod.LOG_HITS, set())
        self.assertIsNotNone(mod.route(make_event(mod, rule="(whitelist)")))


class TestBackwardsCompatibility(unittest.TestCase):
    def test_line_without_new_fields_still_parses(self):
        mod = load_notifier()
        line = ("[2026-12-24T15:00:00.123Z] | 1234 | 1234-170 | 1.2.3.4 | "
                "example.com | /index.php | GET | agent | exec | ls \\| grep | "
                "/var/www/app.php:42 | LOG\t\t\t\t\n")
        e = mod.parse_line(line)
        self.assertIsNotNone(e)
        self.assertEqual(e.action, "LOG")
        self.assertEqual(e.rule, "")
        self.assertEqual(e.func, "exec")
        self.assertEqual(e.referer, "")

    def test_line_with_trailing_fields_parses(self):
        mod = load_notifier()
        line = ("[2026-12-24T15:00:00.123Z] | 1234 | 1234-170 | 1.2.3.4 | "
                "example.com | /index.php | GET | agent | exec | ls | "
                "/var/www/app.php:42 | LOG\t(whitelist)\tbt\tvars\tref\n")
        e = mod.parse_line(line)
        self.assertIsNotNone(e)
        self.assertEqual(e.rule, "(whitelist)")
        self.assertEqual(e.referer, "ref")
        self.assertEqual(self.mod_hit(mod, e), "whitelist")

    @staticmethod
    def mod_hit(mod, e):
        return mod.hit_of(e)


if __name__ == "__main__":
    unittest.main(verbosity=2)
