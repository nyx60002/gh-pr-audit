"""Collect and report on open GitHub pull requests."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

ALLOWED_GH_PREFIXES = (
    "/usr/bin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/snap/bin",
    os.path.join(os.path.expanduser("~"), ".local", "bin"),
)


class GhExecutableError(RuntimeError):
    """Raised when the gh executable cannot be used or a command fails."""


class AuthError(GhExecutableError):
    """The GitHub CLI needs valid credentials."""


class RateLimitError(GhExecutableError):
    """GitHub rejected the request because a rate limit was reached."""


class NetworkError(GhExecutableError):
    """The GitHub CLI could not reach the service."""


def resolve_gh_path(override=None):
    """Return a validated absolute path to gh, never executing it."""
    if override:
        candidate = Path(override)
        if not candidate.is_absolute():
            raise GhExecutableError("GH_PR_AUDIT_GH_PATH must be an absolute path")
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise GhExecutableError("gh executable is missing or not executable")
        resolved = str(candidate.resolve())
        if not any(
            resolved == prefix or resolved.startswith(prefix + os.sep)
            for prefix in ALLOWED_GH_PREFIXES
        ):
            raise GhExecutableError("gh executable is outside the allowed locations")
        return resolved

    found = shutil.which("gh")
    if not found:
        raise GhExecutableError("gh executable not found on PATH")
    return str(Path(found).resolve())


_TOKEN_RE = re.compile(r"(?i)\b(?:gho_|ghp_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]+")
_URL_USERINFO_RE = re.compile(
    r"(?i)(?P<scheme>[a-z][a-z0-9+.-]*://)(?P<user>[^/@\s:]+):(?P<password>[^/@\s]+)@"
)


def redact(text):
    """Redact common GitHub tokens and token-bearing URL userinfo."""
    text = _TOKEN_RE.sub("[REDACTED]", text)
    return _URL_USERINFO_RE.sub(
        lambda m: f"{m.group('scheme')}{m.group('user')}:[REDACTED]@", text
    )


@dataclass(frozen=True)
class PR:
    repo: str
    number: int
    title: str
    url: str
    is_draft: bool
    author: str
    updated_at: datetime
    labels: tuple[str, ...] = ()
    assignees: tuple[str, ...] = ()
    last_activity_at: datetime | None = None

    @classmethod
    def from_search(cls, item):
        assignees = tuple(
            a["login"] for a in (item.get("assignees") or ())
            if isinstance(a, dict) and a.get("login")
        )
        raw_activity = item.get("lastActivityAt") or item.get("submittedAt")
        last_activity_at = (
            datetime.fromisoformat(raw_activity.replace("Z", "+00:00"))
            if raw_activity else None
        )
        return cls(
            repo=item["repository"]["nameWithOwner"],
            number=item["number"],
            title=item["title"],
            url=item["url"],
            is_draft=item["isDraft"],
            author=item["author"]["login"],
            updated_at=datetime.fromisoformat(
                item["updatedAt"].replace("Z", "+00:00")
            ),
            assignees=assignees,
            last_activity_at=last_activity_at,
        )


FIELDS = "number,title,url,isDraft,updatedAt,repository,author"
ROLES = ("--author", "--assignee", "--review-requested")


def parse_prs(raw):
    return [PR.from_search(item) for item in json.loads(raw or "[]")]


def fetch_pr_labels(runner, pr):
    """Return the label names of one pull request (one extra API call)."""
    raw = runner([
        "api", "--jq", ".labels | map(.name) | flatten | unique | sort",
        f"repos/{pr.repo}/pulls/{pr.number}",
    ])
    try:
        return [str(name) for name in json.loads(raw)]
    except (RuntimeError, ValueError, json.JSONDecodeError):
        return []


def _annotate_labels(runner, prs, want=()):
    """Add `labels` to each PR by querying the GitHub API once per PR."""
    if not want:
        return list(prs)
    annotated = []
    for pr in prs:
        labels = fetch_pr_labels(runner, pr)
        annotated.append(replace(pr, labels=tuple(labels)))
    return annotated


def _filter_by_labels(prs, want):
    """Keep a PR when any of its labels matches one of the requested labels."""
    if not want:
        return list(prs)
    wanted = {w.casefold() for w in want}
    return [
        pr for pr in prs
        if any(label.casefold() in wanted for label in pr.labels)
    ]


def _collect_with_limit_status(runner, limit, orgs=None):
    found = {}
    if orgs:
        queries = [["--owner", owner] for owner in orgs]
    else:
        queries = [[role, "@me"] for role in ROLES]
    for query in queries:
        args = [
            "search", "prs", *query, "--state", "open",
            "--limit", str(limit), "--json", FIELDS,
        ]
        matches = parse_prs(runner(args))
        for pr in matches:
            found[pr.url] = pr
    # truncated means unique PRs after dedup exceeded the requested cap —
    # not that any single role happened to fill a --limit page.
    truncated = len(found) > limit
    return sorted(found.values(), key=lambda pr: pr.updated_at, reverse=True), truncated


def collect_prs(runner, limit=100, org=None):
    """Collect open PRs for one owner or a comma-separated list of owners.

    The ``org`` parameter keeps the historical single-owner interface when it is
    a plain owner, but also accepts ``acme,health`` so a single call audits
    several organisations at once, deduplicating PRs that appear under more
    than one owner.

    Returns a 2-tuple ``(prs, truncated)`` so callers can distinguish an audit
    that was capped by ``--limit`` (and may be incomplete) from one that
    returned the full set it requested.
    """
    orgs = _normalize_orgs(org)
    prs, truncated = _collect_with_limit_status(runner, limit, orgs=orgs)
    return prs, truncated


def _normalize_orgs(org):
    """Return a de-duplicated tuple of non-empty owners, or None.

    Accepts ``"acme,health"``, surrounding whitespace and blank segments such
    as ``"acme,,health"``. Raises ``ValueError`` when the input contains no
    usable owner (for example ``","``).
    """
    if not org:
        return None
    orgs = tuple(dict.fromkeys(part.strip() for part in org.split(",") if part.strip()))
    if not orgs:
        raise ValueError("at least one non-empty owner is required")
    return orgs


def _effective_activity_at(pr):
    if pr.last_activity_at is not None and pr.last_activity_at > pr.updated_at:
        return pr.last_activity_at
    return pr.updated_at


def find_stale(prs, days=30, now=None, *, require_assignee=False):
    """Return PRs whose latest activity (update or review/comment) is older than `days`."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    return [pr for pr in prs if _effective_activity_at(pr) <= cutoff]


CHECK_FAILURES = ("failure", "timed_out", "cancelled", "action_required", "stale")


def fetch_checks(pr, runner):
    """Fetch check-run conclusions for one PR, degrading to `unknown` on API errors."""
    try:
        raw = runner([
            "api", f"repos/{pr.repo}/commits/refs%2Fpull%2F{pr.number}%2Fhead/check-runs",
        ])
        runs = json.loads(raw).get("check_runs", [])
    except (OSError, subprocess.TimeoutExpired) as exc:
        detail = f"gh check-runs timed out: {exc}" if isinstance(exc, subprocess.TimeoutExpired) else str(exc)
        return {"state": "unknown", "failing_count": 0, "url": None, "error": detail}
    except (RuntimeError, ValueError) as exc:
        return {"state": "unknown", "failing_count": 0, "url": None, "error": str(exc)}

    failing = [run for run in runs if run.get("conclusion") in CHECK_FAILURES]
    pending = [run for run in runs if run.get("status") != "completed"]
    state = "failing" if failing else "pending" if pending else "passing" if runs else "none"
    return {
        "state": state,
        "failing_count": len(failing),
        "url": failing[0].get("html_url") if failing else None,
    }


def _count(number, word):
    return f"{number} {word}" + ("" if number == 1 else "s")


def collect_checks(prs, runner, workers=4):
    """Fetch checks for unique PRs with a bounded worker pool and stable keys."""
    unique = {pr.url: pr for pr in prs}
    if not unique:
        return {}
    count = min(max(workers, 1), 8)
    results = {}
    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = {
            url: pool.submit(fetch_checks, pr, runner)
            for url, pr in unique.items()
        }
        for url, future in futures.items():
            results[url] = future.result()
    return results


def future_prs(prs, now):
    return [pr for pr in prs if pr.updated_at > now]


def format_report(prs, stale, days=30, now=None, *, truncated=False, checks=None):
    now = now or datetime.now(timezone.utc)
    lines = [
        "# PR audit",
        "",
        f"Generated: {now.isoformat()}",
        "",
        f"- {_count(len(prs), 'open PR')}",
        f"- {_count(len(stale), 'stale PR')} (> {days} days without updates)",
        "",
    ]
    if truncated:
        lines += [
            "Warning: Audit truncated — a role search hit --limit. This audit may be incomplete and may not include every open PR.",
            "",
        ]
    future = future_prs(prs, now)
    if future:
        lines += [f"Warning: {_count(len(future), 'PR')} with a future timestamp; age clamped to 0d.", ""]
    if stale:
        lines += ["## Needs action", ""]
        for pr in stale:
            age = max(0, (now - pr.updated_at).days)
            lines.append(
                f"- [{pr.repo}#{pr.number}]({pr.url}) — {pr.title} "
                f"({age}d, @{pr.author})"
            )
        lines.append("")
    if prs:
        lines += ["## All open PRs", ""]
        for pr in prs:
            marker = " — stale" if pr in stale else ""
            if checks and pr.url in checks:
                info = checks[pr.url]
                marker += f" — checks: {info['state']}"
                if info.get("url"):
                    marker += f" ([failure]({info['url']}))"
            lines.append(
                f"- [{pr.repo}#{pr.number}]({pr.url}) — {pr.title} "
                f"@{pr.author} [{', '.join(pr.labels)}]{marker}"
            )
        lines.append("")
    return "\n".join(lines)


_MISSING_REPO_SCOPE_RE = re.compile(
    r"(?:['\"`]?\brepo\b['\"`]?\s+scope\b"
    r"|\bscopes?\b[^\n]*\brepo\b"
    r"|\bthe\s+listed\s+users\s+and\s+repositories\s+cannot\s+be\s+searched\b)",
    re.I,
)

MISSING_REPO_SCOPE_HINT = (
    "gh-pr-audit could not read a private repository. "
    "Grant the 'repo' scope (or an equivalent fine-grained token) and re-run: "
    'gh auth login --scopes "repo"'
)


def _default_runner(args, gh_path=None):
    executable = gh_path or resolve_gh_path()
    result = subprocess.run([executable, *args], capture_output=True, text=True)
    if result.returncode:
        detail = redact(result.stderr.strip()) or f"gh exited {result.returncode}"
        if _MISSING_REPO_SCOPE_RE.search(detail):
            raise AuthError(f"{MISSING_REPO_SCOPE_HINT} ({detail})")
        # gh uses process exit code 4 for authentication. HTTP status codes
        # appear in stderr and are distinct from process exit codes.
        if result.returncode == 4 or re.search(r"\b(?:HTTP 401|authentication required)\b", detail, re.I):
            raise AuthError(f"{MISSING_REPO_SCOPE_HINT} ({detail})")
        if re.search(r"\b(?:HTTP 429|rate[- ]limit)\b", detail, re.I):
            raise RateLimitError(f"GitHub rate limit reached: {detail}")
        if re.search(
            r"\b(?:dial tcp|no such host|connection refused|connection reset|"
            r"network is unreachable|i/o timeout|tls handshake timeout)\b",
            detail, re.I,
        ):
            raise NetworkError(f"GitHub network request failed: {detail}")
        raise GhExecutableError(detail)
    return result.stdout


def main(argv=None, runner=None):
    parser = argparse.ArgumentParser(
        prog="gh-pr-audit",
        description="List every open PR involving @me and flag stale ones.",
    )
    parser.add_argument("--days", type=int, default=30,
                        help="Age threshold for stale PRs (default: 30)")
    parser.add_argument("--limit", type=int, default=100,
                        help="Max PRs per search query (default: 100)")
    parser.add_argument("--format", choices=["md", "json"], default="md")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--org", metavar="OWNER",
                       help="Audit open PRs in an organization (uses gh --owner)")
    scope.add_argument("--mine", action="store_true",
                       help="Audit PRs involving @me (default)")
    parser.add_argument("--checks", action="store_true",
                        help="Include CI check status (one extra gh api call per PR)")
    parser.add_argument("--checks-workers", type=int, default=4,
                        help="Concurrent check lookups, 1-8 (default: 4)")
    parser.add_argument("--label", action="append", default=[], metavar="LABEL",
                        help="Only show PRs that carry one of these labels "
                             "(repeatable)")
    parser.add_argument("--only-stale", action="store_true",
                        help="Show only stale PRs (both Markdown and JSON)")
    parser.add_argument("--verbose", action="store_true",
                        help="Print the resolved gh path to stderr")
    args = parser.parse_args(argv)
    if not 1 <= args.checks_workers <= 8:
        parser.error("--checks-workers must be between 1 and 8")
    if args.limit < 1:
        parser.error("--limit must be at least 1")
    if args.days < 0:
        parser.error("--days must be 0 or greater")

    if runner is None:
        gh_path = resolve_gh_path(os.environ.get("GH_PR_AUDIT_GH_PATH"))
        if args.verbose:
            print(f"gh: {gh_path}", file=sys.stderr)
        runner = partial(_default_runner, gh_path=gh_path)
    now = datetime.now(timezone.utc)
    try:
        orgs = _normalize_orgs(args.org)
    except ValueError:
        parser.error("--org must contain at least one non-empty owner")
    prs, truncated = _collect_with_limit_status(runner, args.limit, orgs=orgs)
    if args.label:
        prs = _filter_by_labels(_annotate_labels(runner, prs, args.label), args.label)
    stale = find_stale(prs, days=args.days, now=now)
    if args.only_stale:
        stale_set = set(stale)
        prs = [pr for pr in prs if pr in stale_set][:args.limit]
        stale = find_stale(prs, days=args.days, now=now)
    future = future_prs(prs, now)
    checks = {}
    if args.checks:
        checks = collect_checks(prs, runner, workers=args.checks_workers)

    if args.format == "json":
        print(json.dumps({
            "generated_at": now.isoformat(),
            "days": args.days,
            "total": len(prs),
            "truncated": truncated,
            "incomplete": truncated,
            "future_count": len(future),
            "future_urls": [pr.url for pr in future],
            "stale": len(stale),
            "pull_requests": [
                {
                    "repo": pr.repo,
                    "number": pr.number,
                    "title": pr.title,
                    "url": pr.url,
                    "author": pr.author,
                    "is_draft": pr.is_draft,
                    "labels": list(pr.labels),
                    "updated_at": pr.updated_at.isoformat(),
                    "stale": pr in stale,
                    "checks": checks.get(pr.url),
                }
                for pr in prs
            ],
        }, indent=2))
    else:
        print(format_report(prs, stale, days=args.days, now=now,
                            truncated=truncated, checks=checks))
    if truncated:
        return 1
    return 0
