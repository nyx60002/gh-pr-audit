# gh-pr-audit

A tiny, dependency-free CLI that finds **every open pull request involving you** on GitHub and flags the ones that have gone stale.

It queries three views at once — PRs you authored, PRs assigned to you, and PRs where your review was requested — deduplicates them, and prints a Markdown report or JSON for automation.

## Why

GitHub's notification inbox is noisy and review requests get buried. This tool answers one question quickly: *which of my open PRs need attention right now?* It uses the authenticated `gh` CLI, so it respects your existing token and works with private repositories you can access.

## Requirements

- Python 3.10+
- [GitHub CLI](https://cli.github.com/) (`gh`) installed and authenticated (`gh auth login`)

No third-party Python packages.

## Install

```bash
git clone https://github.com/nyx60002/gh-pr-audit.git
cd gh-pr-audit
python -m pip install -e .
```

## Usage

```bash
# Markdown report, 30-day stale threshold
python -m gh_pr_audit

# JSON for scripts and dashboards
python -m gh_pr_audit --format json

# Custom threshold and per-query result limit
python -m gh_pr_audit --days 14 --limit 200

# Audit every open PR owned by an organization instead of your own
python -m gh_pr_audit --org my-org --days 7

# Only show PRs carrying one of these labels (repeatable)
python -m gh_pr_audit --label bug --label "good first issue"

# Only show stale PRs (both Markdown and JSON; --limit applies after the filter)
python -m gh_pr_audit --only-stale --days 7 --format json

# Include CI check status (one extra gh api call per PR)
python -m gh_pr_audit --checks

# Bound concurrent check lookups (1-8, default 4)
python -m gh_pr_audit --checks --checks-workers 8
```

Installed entry point:

```bash
gh-pr-audit --days 7
```

Sample Markdown output:

```markdown
# PR audit

Generated: 2026-11-30T14:00:00+00:00

- 3 open PRs
- 1 stale PR (>= 30 days without updates)

## Needs action

- [owner/repo#42](https://github.com/owner/repo/pull/42) — Fix redirect (45d, @alice)
```

The JSON output also carries `truncated`, `future_count`, `future_urls`, `stale`, and a per-PR `checks` object when `--checks` is used, so automation can detect the same warnings shown in Markdown.

A PR is considered stale when its latest activity timestamp (update, or a more recent review/comment when available) is **at or before** `now - N days` — the cutoff is inclusive. A PR exactly `N` days old is stale; one second newer is not.

## Known limitations

- Each search query is capped by `--limit` (default 100). JSON sets `truncated` to `true` (and Markdown warns that the audit may be incomplete) only when the number of unique PRs after deduplication exceeds that cap — not merely because one role returned exactly `--limit` rows. Increase the limit to check for more results.
- CI status is opt-in via `--checks`; without it the report shows only activity dates. API errors degrade to `checks: unknown` instead of failing the audit.
- Requires the `repo` scope on the `gh` token to see private repositories.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and the TDD workflow. Contributions are welcome, especially the issues labelled `good first issue` and `help wanted`. Please use the [bug report](https://github.com/nyx60002/gh-pr-audit/issues/new?template=bug_report.yml) or [feature request](https://github.com/nyx60002/gh-pr-audit/issues/new?template=feature_request.yml) template and follow the [pull request checklist](.github/PULL_REQUEST_TEMPLATE.md).

This project practices strict **TDD**: write a failing test first, watch it fail for the expected reason, write the minimal code to pass, then refactor. No production code without a failing test.

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Please open an issue before large changes, link it from your PR, and keep PRs focused on one behaviour.

## License

MIT — see [LICENSE](LICENSE).
