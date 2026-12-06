# RepoSentinel

**Catch common repository security footguns before they ship.**

RepoSentinel is a lightweight, local-first scanner for Git repositories. It checks tracked project content (and optionally hidden files) for common hard-coded credential patterns and reviews GitHub Actions workflows for risky permission settings.

## Install

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
```

## Usage

Scan the current repository:

```bash
reposentinel
```

Scan a specific checkout and emit JSON:

```bash
reposentinel ../my-project --json
```

Include hidden files such as `.env`:

```bash
reposentinel --include-hidden
```

Fail on medium-severity findings too:

```bash
reposentinel --fail-on medium
```

## Built-in rules

| Rule | Severity | What it flags |
| --- | --- | --- |
| `private-key` | High | PEM private-key headers |
| `aws-access-key` | High | AWS access-key ID pattern |
| `github-token` | High | GitHub token prefixes |
| `slack-token` | High | Slack token prefixes |
| `generic-secret-assignment` | High | Credential-like assignments with quoted values |
| `workflow-write-all` | Medium | Broad GitHub Actions write-all permissions |
| `workflow-pull-request-target` | High | Workflows using the privileged pull_request_target event |
| `workflow-content-write` | Medium | Workflows granting contents: write |

## Safety and limitations

- Secret matches are redacted in output; do not paste real credentials into issue reports.
- Hidden files and directories are excluded by default. Use `--include-hidden` to scan them.
- Large files over 1 MB, binary files, and common generated/vendor directories are skipped.
- Pattern matching can produce false positives and cannot prove a repository is secret-free.
- Workflow checks are heuristic. Review the surrounding job steps and token exposure before changing permissions.

RepoSentinel runs locally and does not upload repository contents.

## License

MIT
