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


class TestJsonLogFormat(unittest.TestCase):
    """guard.log_format=json lines parse into the same Event as text
    lines; null request fields become '-'."""

    def setUp(self):
        self.mod = load_notifier(
            WECOM_URL_BLOCK=_WEBHOOK, WECOM_URL_LOG=_WEBHOOK,
            MIN_ACTION="LOG")

    def test_json_line_parses(self):
        line = ('{"ts":"2026-12-30T10:00:00.123Z","pid":42,'
                '"request_id":"rid-1","ip":"1.2.3.4","host":"example.com",'
                '"uri":"/index.php","method":"GET","user_agent":"agent",'
                '"func":"exec","args":"ls -la","file":"/app/a.php","line":7,'
                '"action":"BLOCK","rule":"\\\\b(rm|curl)\\\\b",'
                '"backtrace":"f@/app/a.php:7","request_vars":null,'
                '"referer":null}\n')
        e = self.mod.parse_line(line)
        self.assertIsNotNone(e)
        self.assertEqual(e.action, "BLOCK")
        self.assertEqual(e.func, "exec")
        self.assertEqual(e.args, "ls -la")
        self.assertEqual(e.rule, "\\b(rm|curl)\\b")
        self.assertEqual(e.ts, "2026-12-30T10:00:00.123Z")
        self.assertEqual(e.pid, "42")
        self.assertEqual(e.line, "7")
        self.assertEqual(e.referer, "")
        self.assertEqual(e.request_vars, "")

    def test_json_null_request_fields_become_dash(self):
        line = ('{"ts":"t","pid":1,"request_id":"r","ip":null,"host":null,'
                '"uri":null,"method":null,"user_agent":null,"func":"eval",'
                '"args":"x","file":"Command line code","line":1,'
                '"action":"LOG","rule":"","backtrace":null,'
                '"request_vars":null,"referer":null}\n')
        e = self.mod.parse_line(line)
        self.assertIsNotNone(e)
        self.assertEqual(e.ip, "-")
        self.assertEqual(e.host, "-")
        self.assertEqual(e.uri, "-")
        self.assertEqual(e.method, "-")
        self.assertEqual(e.ua, "-")
        self.assertEqual(e.backtrace, "")

    def test_json_hit_classification_matches_text(self):
        line = ('{"ts":"t","pid":1,"request_id":"r","ip":null,"host":null,'
                '"uri":null,"method":null,"user_agent":null,"func":"exec",'
                '"args":"x","file":"f","line":1,"action":"LOG",'
                '"rule":"(whitelist)","backtrace":null,'
                '"request_vars":null,"referer":null}\n')
        e = self.mod.parse_line(line)
        self.assertEqual(self.mod.hit_of(e), "whitelist")

    def test_broken_json_returns_none(self):
        self.assertIsNone(self.mod.parse_line('{"ts": broken\n'))


class TestWebhookProviders(unittest.TestCase):
    """Slack/Discord/generic destinations route alongside WeCom, and the
    per-provider payload formats match each API."""

    def setUp(self):
        self.mod = load_notifier(
            WECOM_URL_BLOCK="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc",
            SLACK_URL_BLOCK="https://hooks.slack.com/services/T/B/x",
            DISCORD_URL_LOG="https://discord.com/api/webhooks/1/abc",
            WEBHOOK_URL_LOG="https://example.org/hook",
            MIN_ACTION="LOG",
        )

    def test_all_providers_detected(self):
        # DESTINATIONS is the import-time snapshot of the configured URLs.
        dests = {(p, c) for p, c, _, _ in self.mod.DESTINATIONS}
        self.assertIn(("wecom", "BLOCK"), dests)
        self.assertIn(("slack", "BLOCK"), dests)
        self.assertIn(("discord", "LOG"), dests)
        self.assertIn(("webhook", "LOG"), dests)

    def test_route_returns_every_destination_of_the_channel(self):
        e = make_event(self.mod, action="BLOCK")
        dests = self.mod.route(e)
        self.assertIsNotNone(dests)
        provs = {p for p, _ in dests}
        self.assertEqual(provs, {"wecom", "slack"})

    def test_route_none_when_channel_unconfigured(self):
        # No ALLOW URLs in setUp: ALLOW events route to nothing.
        self.assertIsNone(self.mod.route(make_event(self.mod, action="ALLOW")))

    def test_wecom_only_config_still_routes(self):
        mod = load_notifier(WECOM_URL_BLOCK=_WEBHOOK, MIN_ACTION="BLOCK")
        dests = mod.route(make_event(mod, action="BLOCK"))
        self.assertEqual(dests, [("wecom", _WEBHOOK)])

    def test_payload_formats(self):
        import json as _json
        self.assertEqual(
            _json.loads(self.mod.build_payload("wecom", "hi").decode()),
            {"msgtype": "markdown", "markdown": {"content": "hi"}})
        self.assertEqual(
            _json.loads(self.mod.build_payload("slack", "hi").decode()),
            {"text": "hi"})
        self.assertEqual(
            _json.loads(self.mod.build_payload("discord", "hi").decode()),
            {"content": "hi"})
        self.assertEqual(
            _json.loads(self.mod.build_payload("webhook", "hi").decode()),
            {"text": "hi"})

    def test_provider_content_limits(self):
        # Discord caps at 2000, Slack at 3000; MAX_CONTENT (default 3800)
        # is the ceiling for WeCom/generic.
        self.assertEqual(self.mod.provider_content_limit("discord"), 2000)
        self.assertEqual(self.mod.provider_content_limit("slack"), 3000)
        self.assertEqual(self.mod.provider_content_limit("wecom"),
                         self.mod.MAX_CONTENT)
        self.assertEqual(self.mod.provider_content_limit("webhook"),
                         self.mod.MAX_CONTENT)

    def test_block_required_any_provider(self):
        # Only a LOG URL configured: BLOCK channel empty -> config error.
        mod = load_notifier(SLACK_URL_LOG="https://hooks.slack.com/services/T/B/x")
        errs = mod.config_errors()
        self.assertTrue(any("BLOCK" in e for e in errs))

        # A Slack BLOCK URL alone satisfies the requirement.
        mod2 = load_notifier(SLACK_URL_BLOCK="https://hooks.slack.com/services/T/B/x")
        self.assertEqual(mod2.config_errors(), [])

    def test_default_allowed_hosts_cover_all_providers(self):
        for host in ("qyapi.weixin.qq.com", "hooks.slack.com",
                     "discord.com", "discordapp.com"):
            self.assertIn(host, self.mod.ALLOWED_WEBHOOK_HOSTS, host)


if __name__ == "__main__":
    unittest.main(verbosity=2)
