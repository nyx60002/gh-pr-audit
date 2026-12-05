import contextlib
import io
import json
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch as mock_patch
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from subprocess import CompletedProcess, TimeoutExpired

from gh_pr_audit.audit import (
    PR, AuthError, GhExecutableError, NetworkError, RateLimitError,
    _annotate_labels, _default_runner, _filter_by_labels,
    collect_prs, collect_checks, find_stale, format_report,
    fetch_checks, fetch_pr_labels, main, parse_prs, redact, resolve_gh_path,
)

SAMPLE = json.dumps([{
    "number": 12, "title": "Fix redirect", "url": "https://github.com/o/r/pull/12",
    "isDraft": False, "updatedAt": "2026-11-20T10:00:00Z",
    "repository": {"nameWithOwner": "o/r"}, "author": {"login": "alice"},
}])


class RedactTest(unittest.TestCase):
    def test_redacts_token_prefixes(self):
        prefixes = ["gho_", "ghp_", "ghu_", "ghs_", "ghr_", "github_pat_"]
        result = redact(" ".join(p + "secret123" for p in prefixes))
        for prefix in prefixes:
            self.assertNotIn(prefix + "secret123", result)
        self.assertEqual(result.count("[REDACTED]"), len(prefixes))

    def test_redacts_url_userinfo(self):
        secret = "plain" + "secret123"
        original = "https://x-access-token:" + secret + "@github.com/o/r.git"

        result = redact(original)

        self.assertNotIn(secret, result)
        self.assertIn("[REDACTED]@", result)

    def test_redacts_any_url_userinfo_password(self):
        password = "my" + "RandomSecret123"
        for username in ("user", "oauth2", "x-access-token"):
            with self.subTest(username=username):
                original = f"https://{username}:{password}@github.com/o/r.git"
                result = redact(original)
                self.assertNotIn(password, result)
                self.assertIn("[REDACTED]@", result)
                self.assertIn("github.com/o/r.git", result)

    def test_preserves_unrelated_text(self):
        self.assertEqual(redact("ordinary error message"), "ordinary error message")


class GhRunnerFailureTest(unittest.TestCase):
    def failure(self, returncode, stderr):
        args = ["search", "prs"]
        executable = "/usr/bin/gh"
        result = CompletedProcess([executable, *args], returncode, stdout="", stderr=stderr)
        with mock_patch("gh_pr_audit.audit.subprocess.run", return_value=result):
            with self.assertRaises(RuntimeError) as caught:
                _default_runner(args, gh_path=executable)
        return caught.exception

    def test_authentication_failure_from_exit_code_or_http_status(self):
        for returncode, stderr in (
            (4, ""),
            (1, "HTTP 401: Bad credentials (https://api.github.com/search/issues)"),
            (1, "gh: Bad credentials (HTTP 401)"),
        ):
            with self.subTest(returncode=returncode, stderr=stderr):
                error = self.failure(returncode, stderr)
                self.assertIsInstance(error, AuthError)
                self.assertIsInstance(error, GhExecutableError)
                self.assertIn("auth", str(error).lower())
                if stderr:
                    self.assertIn(stderr, str(error))

    def test_network_failure_preserves_connection_diagnostic(self):
        stderr = "Get https://api.github.com/search/issues: dial tcp: lookup api.github.com: no such host"
        error = self.failure(1, stderr)

        self.assertIsInstance(error, NetworkError)
        self.assertIsInstance(error, GhExecutableError)
        self.assertIn("network", str(error).lower())
        self.assertIn("no such host", str(error))

    def test_rate_limit_failure_handles_both_http_statuses(self):
        for stderr in (
            "HTTP 403: API rate limit exceeded (https://api.github.com/search/issues)",
            "gh: You have exceeded a secondary rate limit (HTTP 403)",
            "gh: Too Many Requests (HTTP 429)",
        ):
            with self.subTest(stderr=stderr):
                error = self.failure(1, stderr)
                self.assertIsInstance(error, RateLimitError)
                self.assertIsInstance(error, GhExecutableError)
                self.assertIn("rate limit", str(error).lower())
                self.assertIn(stderr, str(error))

    def test_unclassified_failures_keep_their_diagnostics(self):
        for returncode, stderr, diagnostic in (
            (1, "", "gh exited 1"),
            (2, "", "gh exited 2"),
            (1, "HTTP 422: Validation Failed", "Validation Failed"),
            (1, "gh: Resource not accessible by integration (HTTP 403)", "HTTP 403"),
        ):
            with self.subTest(returncode=returncode, stderr=stderr):
                error = self.failure(returncode, stderr)
                self.assertNotIsInstance(error, (AuthError, NetworkError, RateLimitError))
                self.assertIsInstance(error, GhExecutableError)
                self.assertIn(diagnostic, str(error))

    def test_missing_repo_scope_gives_actionable_auth_error(self):
        for returncode, stderr in (
            (1, "gh: To search private repositories, grant the 'repo' scope (HTTP 403)"),
            (1, "HTTP 403: Resource not accessible by personal access token (requires one of the following scopes: ['repo'])"),
            (1, "HTTP 422: Validation Failed (The listed users and repositories cannot be searched either because the resources do not exist or you do not have permission to view them.)"),
            (1, "Error: Authentication required"),
        ):
            with self.subTest(returncode=returncode, stderr=stderr):
                error = self.failure(returncode, stderr)
                self.assertIsInstance(error, AuthError)
                self.assertIsInstance(error, GhExecutableError)
                self.assertIn("repo", str(error))
                self.assertIn('gh auth login --scopes "repo', str(error))

    def test_classified_stderr_redacts_tokens_and_url_userinfo(self):
        token = "ghp_fixture_not_a_real_token"
        url_secret = "fixture-userinfo"
        stderr = f"HTTP 401: Bad credentials for {token} (https://x-access-token:{url_secret}@github.test/)"
        error = self.failure(1, stderr)

        self.assertIsInstance(error, AuthError)
        self.assertIn("Bad credentials for [REDACTED]", str(error))
        self.assertIn("https://x-access-token:[REDACTED]@github.test/", str(error))
        self.assertNotIn(token, str(error))
        self.assertNotIn(url_secret, str(error))


class ParsePrsTest(unittest.TestCase):
    def test_extracts_search_fields_into_pr(self):
        prs = parse_prs(SAMPLE)
        self.assertEqual(len(prs), 1)
        pr = prs[0]
        self.assertEqual(pr.repo, "o/r")
        self.assertEqual(pr.number, 12)
        self.assertEqual(pr.url, "https://github.com/o/r/pull/12")
        self.assertFalse(pr.is_draft)
        self.assertEqual(pr.author, "alice")
        self.assertEqual(pr.updated_at, datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc))


class CollectPrsTest(unittest.TestCase):
    def test_deduplicates_across_roles_and_forwards_limit(self):
        calls = []
        def runner(args):
            calls.append(args)
            joined = " ".join(args)
            return SAMPLE if "--author" in joined or "--review-requested" in joined else "[]"
        prs, _ = collect_prs(runner=runner, limit=25)
        self.assertEqual(len(prs), 1)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all("--limit" in c and "25" in c for c in calls))

    def test_collect_prs_returns_truncation_flag(self):
        def pr_dict(repo, number, url):
            return {
                "number": number,
                "title": "Fix",
                "url": url,
                "isDraft": False,
                "updatedAt": "2026-11-20T10:00:00Z",
                "repository": {"nameWithOwner": repo},
                "author": {"login": "alice"},
            }

        def runner_limited(args):
            if "--author" in args:
                return json.dumps([
                    pr_dict("o/r", 1, "https://github.com/o/r/pull/1"),
                    pr_dict("o/r", 2, "https://github.com/o/r/pull/2"),
                ])
            return "[]"

        # unique == limit is NOT truncation (a filled page != capped results)
        prs, truncated = collect_prs(runner=runner_limited, limit=2)
        self.assertEqual(len(prs), 2)
        self.assertFalse(truncated)

        # unique > limit IS truncation
        def runner_overflow(args):
            if "--author" in args:
                return json.dumps([
                    pr_dict("o/r", i, f"https://github.com/o/r/pull/{i}") for i in range(1, 4)
                ])
            return "[]"

        prs_over, truncated_over = collect_prs(runner=runner_overflow, limit=2)
        self.assertEqual(len(prs_over), 3)
        self.assertTrue(truncated_over)

        prs2, truncated2 = collect_prs(runner=runner_limited, limit=3)
        self.assertEqual(len(prs2), 2)
        self.assertFalse(truncated2)

        def runner_org(args):
            if "--owner" in args:
                return json.dumps([pr_dict("acme/r", 1,
                                           "https://github.com/acme/r/pull/1")])
            return "[]"

        prs3, truncated3 = collect_prs(runner=runner_org, limit=2, org="acme")
        self.assertEqual(len(prs3), 1)
        self.assertFalse(truncated3)


class FindStaleTest(unittest.TestCase):
    def test_flags_only_prs_older_than_threshold(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        recent = PR("o/r", 1, "new", "https://github.com/o/r/pull/1", False, "alice", now-timedelta(days=29))
        old = PR("o/r", 2, "old", "https://github.com/o/r/pull/2", False, "alice", now-timedelta(days=31))
        self.assertEqual(find_stale([recent, old], days=30, now=now), [old])

    def test_unassigned_pr_with_recent_review_is_not_stale(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        active = PR(
            "o/r", 3, "active unassigned", "https://github.com/o/r/pull/3",
            False, "alice", now - timedelta(days=10),
            assignees=(), last_activity_at=now - timedelta(days=2),
        )
        self.assertEqual(find_stale([active], days=5, now=now), [])
        self.assertEqual(find_stale([active], days=5, now=now, require_assignee=True), [])

    def test_unassigned_pr_without_recent_activity_is_stale(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        inactive = PR(
            "o/r", 4, "stale unassigned", "https://github.com/o/r/pull/4",
            False, "alice", now - timedelta(days=10),
            assignees=(), last_activity_at=None,
        )
        self.assertEqual(find_stale([inactive], days=5, now=now), [inactive])
        self.assertEqual(find_stale([inactive], days=5, now=now, require_assignee=True), [inactive])


class FormatReportTest(unittest.TestCase):
    def test_report_includes_links_and_stale_count(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        pr = PR("o/r", 7, "Fix", "https://github.com/o/r/pull/7", False, "alice", now-timedelta(days=40))
        text = format_report([pr], [pr], days=30, now=now)
        self.assertIn("# PR audit", text)
        self.assertIn("https://github.com/o/r/pull/7", text)
        self.assertIn("1 open PR", text)
        self.assertIn("1 stale PR", text)

    def test_future_timestamp_is_clamped_to_zero_age(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        pr = PR("o/r", 9, "Future", "https://github.com/o/r/pull/9",
                False, "alice", now + timedelta(days=3))

        text = format_report([pr], [pr], days=30, now=now)

        self.assertIn("(0d, @alice)", text)
        self.assertNotIn("(-3d", text)

    def test_report_warns_about_future_timestamps(self):
        now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        pr = PR("o/r", 9, "Future", "https://github.com/o/r/pull/9",
                False, "alice", now + timedelta(days=3))

        text = format_report([pr], [], days=30, now=now)

        self.assertIn("Warning: 1 PR with a future timestamp", text)


class ChecksTest(unittest.TestCase):
    FAILING_RUNS = json.dumps({"total_count": 1, "check_runs": [{
        "name": "CI", "status": "completed", "conclusion": "failure",
        "html_url": "https://github.com/o/r/actions/runs/1",
    }]})
    PASSING_RUNS = json.dumps({"total_count": 1, "check_runs": [{
        "name": "CI", "status": "completed", "conclusion": "success",
        "html_url": "https://github.com/o/r/actions/runs/2",
    }]})

    def _runner(self, calls, payload=PASSING_RUNS):
        def runner(args):
            calls.append(args)
            if "api" in args:
                return payload
            return SAMPLE if "--author" in " ".join(args) else "[]"
        return runner

    def test_checks_flag_adds_one_api_call_per_pr(self):
        calls = []
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--checks", "--format", "json"], runner=self._runner(calls))
        payload = json.loads(out.getvalue())

        self.assertEqual(len([c for c in calls if "api" in c]), 1)
        self.assertEqual(payload["pull_requests"][0]["checks"]["state"], "passing")

    def test_no_checks_calls_when_flag_absent(self):
        calls = []
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--format", "json"], runner=self._runner(calls))

        self.assertFalse(any("api" in c for c in calls))
        self.assertIsNone(json.loads(out.getvalue())["pull_requests"][0]["checks"])

    def test_failing_checks_are_visible_in_markdown_and_json(self):
        calls = []
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--checks", "--format", "json"],
                 runner=self._runner(calls, self.FAILING_RUNS))
        payload = json.loads(out.getvalue())
        checks = payload["pull_requests"][0]["checks"]

        self.assertEqual(checks["state"], "failing")
        self.assertEqual(checks["failing_count"], 1)
        self.assertIn("https://github.com/o/r/actions/runs/1", checks["url"])

        md = io.StringIO()
        with contextlib.redirect_stdout(md):
            main(["--checks", "--format", "md"],
                 runner=self._runner([], self.FAILING_RUNS))
        self.assertIn("checks: failing", md.getvalue())
        self.assertIn("https://github.com/o/r/actions/runs/1", md.getvalue())

    def test_api_error_degrades_to_unknown(self):
        def runner(args):
            if "api" in args:
                raise RuntimeError("HTTP 403 rate limit")
            return SAMPLE if "--author" in " ".join(args) else "[]"

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--checks", "--format", "json"], runner=runner)
        checks = json.loads(out.getvalue())["pull_requests"][0]["checks"]

        self.assertEqual(checks["state"], "unknown")
        self.assertEqual(checks["url"], None)


class ChecksConcurrencyTest(unittest.TestCase):
    def _many_prs(self):
        records = []
        for number in range(20, 26):
            record = json.loads(SAMPLE)[0]
            record["number"] = number
            record["url"] = f"https://github.com/o/r/pull/{number}"
            records.append(record)
        return json.dumps(records)

    def test_worker_limit_is_respected(self):
        active = 0
        peak = 0
        lock = threading.Lock()

        def runner(args):
            nonlocal active, peak
            if "api" in args:
                with lock:
                    active += 1
                    peak = max(peak, active)
                time.sleep(0.02)
                with lock:
                    active -= 1
                return ChecksTest.PASSING_RUNS
            return self._many_prs() if "--author" in " ".join(args) else "[]"

        with contextlib.redirect_stdout(io.StringIO()):
            main(["--checks", "--checks-workers", "2", "--format", "json"], runner=runner)

        self.assertGreaterEqual(peak, 2)
        self.assertLessEqual(peak, 2)

    def test_fetch_checks_degrades_on_os_error(self) -> None:
        pr = PR("o/r", 1, "Fix", "https://github.com/o/r/pull/1",
                False, "alice", datetime(2026, 11, 1, tzinfo=timezone.utc))

        def runner(args):
            raise OSError("gh: No such file or directory")

        result = fetch_checks(pr, runner)

        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["failing_count"], 0)
        self.assertIn("No such file", result["error"])

    def test_fetch_checks_degrades_on_timeout(self) -> None:
        pr = PR("o/r", 2, "Fix", "https://github.com/o/r/pull/2",
                False, "alice", datetime(2026, 11, 1, tzinfo=timezone.utc))

        def runner(args):
            raise TimeoutExpired("gh", 30)

        result = fetch_checks(pr, runner)

        self.assertEqual(result["state"], "unknown")
        self.assertIn("timed out", result["error"].lower())

    def test_collect_checks_survives_one_failing_runner(self) -> None:
        prs = [
            PR("o/r", n, "Fix", f"https://github.com/o/r/pull/{n}",
               False, "alice", datetime(2026, 11, 1, tzinfo=timezone.utc))
            for n in (1, 2, 3)
        ]

        def runner(args):
            if "refs%2Fpull%2F2%2Fhead" in " ".join(args):
                raise OSError("gh absent")
            return ChecksTest.PASSING_RUNS

        result = collect_checks(prs, runner)

        self.assertEqual(len(result), 3)
        self.assertEqual(result[prs[0].url]["state"], "passing")
        self.assertEqual(result[prs[1].url]["state"], "unknown")
        self.assertEqual(result[prs[2].url]["state"], "passing")

    def test_find_stale_cutoff_is_inclusive(self) -> None:
        """Issue #23: updated_at exatamente em now-days é stale (limite inclusivo)."""
        now = datetime(2026, 12, 4, tzinfo=timezone.utc)
        at_cutoff = PR("o/r", 9, "Fix", "https://github.com/o/r/pull/9",
                       False, "alice", now - timedelta(days=5))
        just_newer = PR("o/r", 10, "Fix", "https://github.com/o/r/pull/10",
                        False, "alice", now - timedelta(days=5) + timedelta(seconds=1))

        result = find_stale([at_cutoff, just_newer], days=5, now=now)

        self.assertEqual(result, [at_cutoff])

    def test_pr_without_assignee_but_recent_review_is_not_stale(self) -> None:
        """Issue #24: ausência de assignee não é sinônimo de vencimento."""
        now = datetime(2026, 12, 4, tzinfo=timezone.utc)
        pr = PR("o/r", 7, "Fix", "https://github.com/o/r/pull/7",
                False, "alice", now - timedelta(days=10),
                last_activity_at=now - timedelta(days=2))  # review recente

        self.assertEqual(find_stale([pr], days=5, now=now), [])

    def test_pr_without_assignee_and_no_activity_is_stale(self) -> None:
        now = datetime(2026, 12, 4, tzinfo=timezone.utc)
        pr = PR("o/r", 8, "Fix", "https://github.com/o/r/pull/8",
                False, "alice", now - timedelta(days=10))

        self.assertEqual(find_stale([pr], days=5, now=now), [pr])

    def test_only_stale_filters_markdown_to_stale_prs(self) -> None:
        """Issue #38: --only-stale mantém só PRs vencidos na saída Markdown."""
        from datetime import datetime as dt, timedelta as td, timezone as tz
        now = dt(2026, 12, 4, tzinfo=tz.utc)
        stale = PR("o/r", 11, "Old", "https://github.com/o/r/pull/11",
                   False, "alice", now - td(days=40))
        fresh = PR("o/r", 12, "New", "https://github.com/o/r/pull/12",
                   False, "bob", now - td(days=1))
        payload = json.dumps([
            {"number": 11, "title": "Old", "url": stale.url, "isDraft": False,
             "updatedAt": stale.updated_at.isoformat(),
             "repository": {"nameWithOwner": "o/r"}, "author": {"login": "alice"}},
            {"number": 12, "title": "New", "url": fresh.url, "isDraft": False,
             "updatedAt": fresh.updated_at.isoformat(),
             "repository": {"nameWithOwner": "o/r"}, "author": {"login": "bob"}},
        ])
        out = io.StringIO()
        with mock_patch("gh_pr_audit.audit.datetime", wraps=dt) as clock:
            clock.now.return_value = now
            with contextlib.redirect_stdout(out):
                main(["--days", "30", "--only-stale"], runner=lambda args: payload)
        text = out.getvalue()
        self.assertIn("Old", text)
        self.assertNotIn("New", text)

    def test_only_stale_json_keeps_truncated_flag(self) -> None:
        """Issue #38: JSON com only_stale preserva truncated/incomplete."""
        from datetime import datetime as dt, timedelta as td, timezone as tz
        now = dt(2026, 12, 4, tzinfo=tz.utc)
        pr = PR("o/r", 13, "Old", "https://github.com/o/r/pull/13",
                False, "alice", now - td(days=40))
        pr2 = PR("o/r", 14, "Old2", "https://github.com/o/r/pull/14",
                 False, "alice", now - td(days=40))
        payload = json.dumps([
            {"number": n, "title": title, "url": url, "isDraft": False,
             "updatedAt": (now - td(days=40)).isoformat(),
             "repository": {"nameWithOwner": "o/r"}, "author": {"login": "alice"}}
            for n, title, url in ((13, "Old", pr.url), (14, "Old2", pr2.url))
        ])
        out = io.StringIO()
        with mock_patch("gh_pr_audit.audit.datetime", wraps=dt) as clock:
            clock.now.return_value = now
            with contextlib.redirect_stdout(out):
                main(["--days", "30", "--limit", "1", "--only-stale", "--format", "json"],
                     runner=lambda args: payload)
        data = json.loads(out.getvalue())
        self.assertTrue(data["truncated"])
        self.assertEqual(data["total"], 1)
        self.assertTrue(all(p["stale"] for p in data["pull_requests"]))

    def test_only_stale_json_drops_future_urls_from_filtered_prs(self) -> None:
        """Issue #43: future warnings must describe the filtered output."""
        from datetime import datetime as dt
        from datetime import timedelta as td
        from datetime import timezone as tz
        now = dt(2026, 12, 4, tzinfo=tz.utc)
        stale_url = "https://github.com/o/r/pull/40"
        future_url = "https://github.com/o/r/pull/41"
        payload = json.dumps([
            {"number": 40, "title": "Old", "url": stale_url, "isDraft": False,
             "updatedAt": (now - td(days=40)).isoformat(),
             "repository": {"nameWithOwner": "o/r"}, "author": {"login": "alice"}},
            {"number": 41, "title": "Future", "url": future_url, "isDraft": False,
             "updatedAt": (now + td(days=3)).isoformat(),
             "repository": {"nameWithOwner": "o/r"}, "author": {"login": "bob"}},
        ])
        out = io.StringIO()
        with mock_patch("gh_pr_audit.audit.datetime", wraps=dt) as clock:
            clock.now.return_value = now
            with contextlib.redirect_stdout(out):
                main(["--days", "30", "--only-stale", "--format", "json"],
                     runner=lambda args: payload)

        data = json.loads(out.getvalue())
        self.assertEqual([pr["url"] for pr in data["pull_requests"]], [stale_url])
        self.assertEqual(data["future_count"], 0)
        self.assertEqual(data["future_urls"], [])

    def test_only_stale_limit_applies_after_filter(self) -> None:
        """Issue #38: --limit conta só os PRs pós-filtro."""
        from datetime import datetime as dt, timedelta as td, timezone as tz
        now = dt(2026, 12, 4, tzinfo=tz.utc)
        payload = json.dumps([
            {"number": n, "title": f"Old {n}", "url": f"https://github.com/o/r/pull/{n}",
             "isDraft": False, "updatedAt": (now - td(days=40)).isoformat(),
             "repository": {"nameWithOwner": "o/r"}, "author": {"login": "alice"}}
            for n in (20, 21)
        ])
        out = io.StringIO()
        with mock_patch("gh_pr_audit.audit.datetime", wraps=dt) as clock:
            clock.now.return_value = now
            with contextlib.redirect_stdout(out):
                main(["--days", "30", "--only-stale", "--limit", "1", "--format", "json"],
                     runner=lambda args: payload)
        data = json.loads(out.getvalue())
        self.assertEqual(data["total"], 1)

    def test_rejects_nonpositive_limit_and_negative_days(self) -> None:
        """Issue #44: invalid bounds must fail before any gh call."""
        from datetime import datetime as dt
        from datetime import timezone as tz

        for argv, expected in (
            (["--limit", "0"], "--limit must be at least 1"),
            (["--days", "-1"], "--days must be 0 or greater"),
        ):
            with self.subTest(argv=argv):
                calls = []
                stderr = io.StringIO()
                with mock_patch("gh_pr_audit.audit.datetime", wraps=dt) as clock:
                    clock.now.return_value = dt(2026, 12, 5, tzinfo=tz.utc)
                    with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                        main(argv, runner=lambda args, calls=calls: calls.append(args))
                self.assertEqual(raised.exception.code, 2)
                self.assertIn(expected, stderr.getvalue())
                self.assertEqual(calls, [])

    def test_without_only_stale_output_is_unchanged(self) -> None:
        from datetime import datetime as dt, timedelta as td, timezone as tz
        now = dt(2026, 12, 4, tzinfo=tz.utc)
        payload = json.dumps([
            {"number": n, "title": t, "url": f"https://github.com/o/r/pull/{n}",
             "isDraft": False, "updatedAt": (now - td(days=d)).isoformat(),
             "repository": {"nameWithOwner": "o/r"}, "author": {"login": "alice"}}
            for n, t, d in ((30, "Old", 40), (31, "New", 1))
        ])
        out = io.StringIO()
        with mock_patch("gh_pr_audit.audit.datetime", wraps=dt) as clock:
            clock.now.return_value = now
            with contextlib.redirect_stdout(out):
                main(["--days", "30", "--format", "json"], runner=lambda args: payload)
        data = json.loads(out.getvalue())
        self.assertEqual(data["total"], 2)
        self.assertEqual(data["stale"], 1)

    def test_duplicate_prs_are_fetched_once(self):
        pr = PR("o/r", 1, "Fix", "https://github.com/o/r/pull/1",
                False, "alice", datetime(2026, 11, 1, tzinfo=timezone.utc))
        calls = []

        def runner(args):
            calls.append(args)
            return ChecksTest.PASSING_RUNS

        result = collect_checks([pr, pr], runner)

        self.assertEqual(len(calls), 1)
        self.assertEqual(result[pr.url]["state"], "passing")


class OrgModeTest(unittest.TestCase):
    def test_collect_prs_uses_owner_filter_for_org(self):
        calls = []

        def runner(args):
            calls.append(args)
            return SAMPLE if "--owner" in args else "[]"

        prs, _ = collect_prs(runner, limit=25, org="acme")

        self.assertEqual(len(prs), 1)
        self.assertEqual(len(calls), 1)
        self.assertIn("--owner", calls[0])
        self.assertIn("acme", calls[0])
        self.assertNotIn("--author", calls[0])

    def test_json_exposes_future_timestamps(self):
        record = json.loads(SAMPLE)[0]
        record["updatedAt"] = "2030-01-01T00:00:00Z"
        payload = json.dumps([record])

        def runner(args):
            return payload if "--author" in " ".join(args) else "[]"

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--format", "json"], runner=runner)
        data = json.loads(out.getvalue())

        self.assertEqual(data["future_count"], 1)
        self.assertEqual(data["future_urls"], ["https://github.com/o/r/pull/12"])

    def test_main_org_flag_reaches_gh_and_conflicts_with_mine(self):
        calls = []

        def runner(args):
            calls.append(args)
            return SAMPLE if "--owner" in args else "[]"

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--org", "acme", "--format", "json"], runner=runner)
        self.assertEqual(json.loads(out.getvalue())["total"], 1)
        self.assertTrue(any("--owner" in c and "acme" in c for c in calls))

    def test_collect_prs_accepts_comma_separated_owners(self):
        calls = []

        def runner(args):
            calls.append(args)
            if "--owner" in args:
                owner = args[args.index("--owner") + 1]
                payload = {
                    "number": 12, "title": "Fix", "url": f"https://github.com/{owner}/r/pull/12",
                    "isDraft": False, "updatedAt": "2026-11-20T10:00:00Z",
                    "repository": {"nameWithOwner": f"{owner}/r"},
                    "author": {"login": "alice"},
                }
                return json.dumps([payload])
            return SAMPLE if "--author" in args else "[]"

        prs, _ = collect_prs(runner, limit=25, org="acme,health")

        self.assertEqual(len(prs), 2)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all("--owner" in c for c in calls))
        self.assertEqual({c[c.index("--owner") + 1] for c in calls}, {"acme", "health"})


    def test_main_comma_separated_org_calls_gh_once_per_owner(self):
        calls = []

        def runner(args):
            calls.append(args)
            if "--owner" in args:
                owner = args[args.index("--owner") + 1]
                return json.dumps([{
                    "number": 13, "title": "Fix", "url": f"https://github.com/{owner}/r/pull/13",
                    "isDraft": False, "updatedAt": "2026-11-20T10:00:00Z",
                    "repository": {"nameWithOwner": f"{owner}/r"},
                    "author": {"login": "alice"},
                }])
            return SAMPLE if "--author" in args else "[]"

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--org", "acme,health", "--format", "json"], runner=runner)

        owners = [
            c[c.index("--owner") + 1] for c in calls if "--owner" in c
        ]
        self.assertEqual(owners, ["acme", "health"])

        data = json.loads(out.getvalue())
        self.assertEqual(data["total"], 2)
        self.assertEqual(len(data["pull_requests"]), 2)
        self.assertEqual(sorted(p["repo"] for p in data["pull_requests"]), ["acme/r", "health/r"])


    def test_collect_prs_ignores_empty_and_whitespace_owners(self):
        calls = []

        def runner(args):
            calls.append(args)
            if "--owner" in args:
                owner = args[args.index("--owner") + 1]
                return json.dumps([{
                    "number": 14, "title": "Fix", "url": f"https://github.com/{owner}/r/pull/14",
                    "isDraft": False, "updatedAt": "2026-11-20T10:00:00Z",
                    "repository": {"nameWithOwner": f"{owner}/r"},
                    "author": {"login": "alice"},
                }])
            return "[]"

        prs, _ = collect_prs(runner, limit=25, org="  acme ,, health  ")

        self.assertEqual(len(prs), 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual({c[c.index("--owner") + 1] for c in calls}, {"acme", "health"})

    def test_collect_prs_rejects_all_empty_owners(self):
        with self.assertRaises(ValueError):
            collect_prs(lambda args: "[]", limit=25, org=",,")

    def test_main_rejects_all_empty_owners(self):
        calls = []

        def runner(args):
            calls.append(args)
            return "[]"

        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                main(["--org", ",,", "--format", "json"], runner=runner)
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(calls, [])

    def test_collect_prs_deduplicates_across_owners(self):
        def pr_dict(repo, number, url):
            return {
                "number": number,
                "title": "Fix",
                "url": url,
                "isDraft": False,
                "updatedAt": "2026-11-20T10:00:00Z",
                "repository": {"nameWithOwner": repo},
                "author": {"login": "alice"},
            }

        def runner(args):
            owner = args[args.index("--owner") + 1] if "--owner" in args else None
            if owner == "acme":
                return json.dumps([
                    pr_dict("acme/r", 1, "https://github.com/acme/r/pull/1"),
                    pr_dict("acme/r", 1, "https://github.com/acme/r/pull/1"),
                ])
            if owner == "health":
                return json.dumps([pr_dict("health/r", 2, "https://github.com/health/r/pull/2")])
            return json.dumps([])

        prs, _ = collect_prs(runner, limit=25, org="acme,health")

        self.assertEqual(len(prs), 2)
        self.assertEqual({p.repo for p in prs}, {"acme/r", "health/r"})
        self.assertEqual({p.number for p in prs}, {1, 2})

        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                main(["--org", "acme", "--mine"], runner=runner)
        self.assertEqual(caught.exception.code, 2)


class ResolveGhPathTest(unittest.TestCase):
    def test_relative_override_is_rejected(self):
        with self.assertRaises(GhExecutableError):
            resolve_gh_path("gh")

    def test_nonexecutable_override_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "gh")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("not executable")
            with mock_patch("gh_pr_audit.audit.ALLOWED_GH_PREFIXES", (directory,)):
                with self.assertRaises(GhExecutableError):
                    resolve_gh_path(path)

    def test_override_outside_allowed_prefixes_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "gh")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(path, 0o755)
            with self.assertRaises(GhExecutableError):
                resolve_gh_path(path)

    def test_valid_absolute_override_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "gh")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("#!/bin/sh\n")
            os.chmod(path, 0o755)
            with mock_patch("gh_pr_audit.audit.ALLOWED_GH_PREFIXES", (directory,)):
                self.assertEqual(resolve_gh_path(path), os.path.realpath(path))

    def test_verbose_prints_resolved_path_to_stderr(self):
        err = io.StringIO()
        out = io.StringIO()
        with mock_patch("gh_pr_audit.audit.resolve_gh_path", return_value="/usr/bin/gh"), \
             mock_patch("gh_pr_audit.audit._default_runner", return_value="[]"):
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                main(["--format", "json", "--verbose"])

        self.assertIn("gh: /usr/bin/gh", err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["total"], 0)

    def test_injected_runner_never_resolves_gh(self):
        def runner(args):
            return SAMPLE if "--author" in " ".join(args) else "[]"

        with mock_patch("gh_pr_audit.audit.resolve_gh_path",
                        side_effect=AssertionError("must not resolve gh")):
            out = io.StringIO()
            with __import__("contextlib").redirect_stdout(out):
                main(["--format", "json"], runner=runner)

        self.assertEqual(json.loads(out.getvalue())["total"], 1)


class LabelCliTest(unittest.TestCase):
    def _runner(self, label_map=None):
        label_map = label_map or {}

        def runner(args):
            joined = " ".join(args)
            if "search" in joined:
                return SAMPLE
            if "api" in args and "pulls/" in args[-1]:
                repo, number = _parse_pr_api_url(args[-1])
                return json.dumps(label_map.get((repo, int(number)), []))
            raise AssertionError(f"unexpected runner call: {args}")

        return runner

    def test_label_filter_returns_only_prs_with_that_label(self):
        labels = {("o/r", 12): ["bug"]}
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--format", "json", "--label", "bug"], runner=self._runner(labels))
        payload = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["pull_requests"][0]["labels"], ["bug"])

    def test_label_filter_warns_when_no_pr_matches(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--format", "json", "--label", "bug"], runner=self._runner({}))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["total"], 0)

    def test_help_lists_label_flag(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as caught:
                main(["--help"], runner=lambda args: "[]")
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("--label", out.getvalue())


class _FakeRunner:
    """Runner answering search results and per-PR label lookups from maps."""

    def __init__(self, search="[]", labels=None, error_on_labels=False):
        self.search = search
        self.labels = labels or {}
        self.error_on_labels = error_on_labels
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        joined = " ".join(args)
        if "search" in joined:
            return self.search
        if "api" in args and "pulls/" in args[-1]:
            repo, number = _parse_pr_api_url(args[-1])
            if self.error_on_labels:
                return "{{not valid json"
            return json.dumps(self.labels.get((repo, int(number)), []))
        raise AssertionError(f"unexpected runner call: {args}")


def _parse_pr_api_url(url):
    """Extract (repo, number) from a GitHub API URL like repos/o/r/pulls/12."""
    parts = url.rstrip("/").split("/")
    pulls_idx = parts.index("pulls")
    return "/".join(parts[1:pulls_idx]), parts[pulls_idx + 1]


class LabelFilterTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        self.pr_a = PR("o/r", 1, "Fix", "https://example.com/1", False, "alice",
                       self.now - timedelta(days=40), labels=("bug", "help wanted"))
        self.pr_b = PR("o/r", 2, "Docs", "https://example.com/2", False, "alice",
                       self.now - timedelta(days=40), labels=("documentation",))
        self.pr_c = PR("o/r", 3, "No labels", "https://example.com/3", False, "alice",
                       self.now - timedelta(days=40), labels=())

    def test_keeps_prs_with_a_matching_label(self):
        keep = _filter_by_labels([self.pr_a, self.pr_b, self.pr_c], ["bug"])
        self.assertEqual([pr.number for pr in keep], [1])

    def test_keeps_pr_when_any_label_matches(self):
        keep = _filter_by_labels([self.pr_a, self.pr_b, self.pr_c], ["documentation"])
        self.assertEqual([pr.number for pr in keep], [2])

    def test_no_match_returns_empty(self):
        self.assertEqual(_filter_by_labels([self.pr_a], ["needs-work"]), [])

    def test_label_filter_is_case_insensitive(self):
        pr = PR("o/r", 4, "Beginner", "https://example.com/4", False, "alice",
                self.now - timedelta(days=1), labels=("Good First Issue",))
        self.assertEqual(_filter_by_labels([pr], ["good first issue"]), [pr])
        self.assertEqual(_filter_by_labels([pr], ["GOOD FIRST ISSUE"]), [pr])

    def test_empty_want_returns_all(self):
        self.assertEqual(len(_filter_by_labels([self.pr_a, self.pr_b], [])), 2)


class LabelAnnotationTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 30, tzinfo=timezone.utc)
        self.pr_a = PR("o/r", 1, "Fix", "https://example.com/1", False, "alice",
                       self.now - timedelta(days=40), labels=())
        self.pr_b = PR("o/r", 2, "Docs", "https://example.com/2", False, "alice",
                       self.now - timedelta(days=40), labels=())

    def test_annotate_attaches_labels_from_api(self):
        labels = {("o/r", 1): ["bug"], ("o/r", 2): ["feature"]}
        runner = _FakeRunner(SAMPLE, labels=labels)
        prs = _annotate_labels(runner, [self.pr_a, self.pr_b], want=["bug"])
        self.assertEqual(len(prs), 2)
        self.assertEqual(prs[0].labels, ("bug",))
        self.assertEqual(prs[1].labels, ("feature",))

    def test_annotate_preserves_activity_and_assignees(self):
        pr = PR("o/r", 1, "Fix", "https://example.com/1", False, "alice",
                self.now - timedelta(days=40),
                assignees=("bob",),
                last_activity_at=self.now - timedelta(days=1))
        runner = _FakeRunner(SAMPLE, labels={("o/r", 1): ["bug"]})

        annotated = _annotate_labels(runner, [pr], want=["bug"])[0]

        self.assertEqual(annotated.last_activity_at, pr.last_activity_at)
        self.assertEqual(annotated.assignees, ("bob",))
        self.assertEqual(find_stale([annotated], days=30, now=self.now), [])

    def test_annotate_skips_when_no_want(self):
        runner = _FakeRunner(SAMPLE)
        prs = _annotate_labels(runner, [self.pr_a])
        self.assertEqual(len(prs), 1)
        self.assertEqual(prs[0].labels, ())

    def test_fetch_pr_labels_degrades_on_bad_json(self):
        class BadRunner:
            def __call__(self, args):
                if "api" in args and "pulls/" in args[-1]:
                    return "{not valid json"
                return SAMPLE
        pr = PR("o/r", 1, "x", "https://example.com/1", False, "alice",
                datetime(2026, 11, 30, tzinfo=timezone.utc))
        self.assertEqual(fetch_pr_labels(BadRunner(), pr), [])


class MainTest(unittest.TestCase):
    def test_json_output_is_machine_readable(self):
        def runner(args):
            return SAMPLE if "--author" in " ".join(args) else "[]"
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--format", "json"], runner=runner)
        payload = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["total"], 1)
        self.assertFalse(payload["truncated"])

    def test_duplicate_search_results_do_not_warn_truncation(self):
        record = json.loads(SAMPLE)[0]
        payload = json.dumps([record, dict(record)])

        def runner(args):
            return payload if "--author" in " ".join(args) else "[]"

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--limit", "2", "--format", "json"], runner=runner)
        data = json.loads(out.getvalue())

        self.assertFalse(data["truncated"])
        self.assertEqual(data["total"], 1)

    def test_full_author_page_at_limit_is_not_truncated(self):
        # Acceptance: a single role returning exactly --limit unique PRs is a
        # normal pagination page, not data loss after deduplication.
        records = [
            {
                "number": n,
                "title": f"PR {n}",
                "url": f"https://github.com/o/r/pull/{n}",
                "isDraft": False,
                "updatedAt": "2026-11-20T10:00:00Z",
                "repository": {"nameWithOwner": "o/r"},
                "author": {"login": "alice"},
            }
            for n in range(1, 101)
        ]

        def runner(args):
            return json.dumps(records) if "--author" in args else "[]"

        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--limit", "100", "--format", "json"], runner=runner)
        payload = json.loads(out.getvalue())

        self.assertEqual(code, 0)
        self.assertEqual(payload["total"], 100)
        self.assertFalse(payload["truncated"])

    def test_unique_count_over_limit_sets_truncated(self):
        # Acceptance: truncated follows deduplicated unique count, not per-role
        # row count. Two roles each return 10 distinct PRs under --limit 10.
        authors = [
            {
                "number": n,
                "title": f"Author {n}",
                "url": f"https://github.com/o/r/pull/{n}",
                "isDraft": False,
                "updatedAt": "2026-11-20T10:00:00Z",
                "repository": {"nameWithOwner": "o/r"},
                "author": {"login": "alice"},
            }
            for n in range(1, 11)
        ]
        assignees = [
            {
                "number": n,
                "title": f"Assignee {n}",
                "url": f"https://github.com/o/r/pull/{n}",
                "isDraft": False,
                "updatedAt": "2026-11-20T10:00:00Z",
                "repository": {"nameWithOwner": "o/r"},
                "author": {"login": "bob"},
            }
            for n in range(11, 21)
        ]

        def runner(args):
            if "--author" in args:
                return json.dumps(authors)
            if "--assignee" in args:
                return json.dumps(assignees)
            return "[]"

        for fmt in ("json", "md"):
            with self.subTest(fmt=fmt):
                out = io.StringIO()
                with redirect_stdout(out):
                    code = main(["--limit", "10", "--format", fmt], runner=runner)
                self.assertEqual(code, 1)
                if fmt == "json":
                    payload = json.loads(out.getvalue())
                    self.assertTrue(payload["truncated"])
                    self.assertEqual(payload["total"], 20)
                else:
                    self.assertIn("may be incomplete", out.getvalue())

    def test_exit_code_reflects_truncation(self):
        sample = json.loads(SAMPLE)[0]
        other = dict(sample, number=13, url="https://github.com/o/r/pull/13")

        def runner(args):
            if "--author" in args:
                return json.dumps([sample])
            if "--assignee" in args:
                return json.dumps([other])
            return "[]"

        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--limit", "1", "--format", "json"], runner=runner)
        self.assertEqual(code, 1)

    def test_exit_code_zero_when_not_truncated(self):
        def runner(args):
            return SAMPLE if "--author" in " ".join(args) else "[]"
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--format", "json"], runner=runner)
        self.assertEqual(code, 0)

    def test_role_at_limit_with_overlap_stays_under_cap(self):
        # Dedup keeps unique count at the cap even when a role filled --limit.
        sample = json.loads(SAMPLE)[0]
        other = dict(sample, number=13, url="https://github.com/o/r/pull/13")

        def runner(args):
            if "--author" in args:
                return json.dumps([sample, other])
            if "--assignee" in args:
                return json.dumps([sample, other])
            return "[]"

        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--limit", "2", "--format", "json"], runner=runner)
        payload = json.loads(out.getvalue())

        self.assertEqual(code, 0)
        self.assertEqual(payload["total"], 2)
        self.assertFalse(payload["truncated"])


class TruncationContractTest(unittest.TestCase):
    def test_json_exposes_incomplete_and_markdown_warns_above_all_prs(self):
        def pr(n):
            return {
                "number": n, "title": f"Fix {n}", "url": f"https://github.com/o/r/pull/{n}",
                "isDraft": False, "updatedAt": "2026-11-20T10:00:00Z",
                "repository": {"nameWithOwner": "o/r"}, "author": {"login": "alice"},
            }

        def runner(args):
            return json.dumps([pr(n) for n in range(1, 7)]) if "--author" in args else "[]"

        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--limit", "3", "--format", "json"], runner=runner)
        payload = json.loads(out.getvalue())
        self.assertEqual(code, 1)
        self.assertTrue(payload["truncated"])
        self.assertTrue(payload["incomplete"])

        md = io.StringIO()
        with redirect_stdout(md):
            main(["--limit", "3", "--format", "md"], runner=runner)
        text = md.getvalue()
        self.assertIn("Audit truncated", text)
        self.assertLess(text.index("Audit truncated"), text.index("## All open PRs"))


if __name__ == "__main__":
    unittest.main()