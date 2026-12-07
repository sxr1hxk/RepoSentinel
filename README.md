# RepoSentinel

**Catch common repository security footguns before they ship.**

RepoSentinel is a lightweight, local-first scanner for Git repositories. It checks project files for common hard-coded credential patterns and reviews GitHub Actions workflows for risky permissions and mutable action references. It runs locally and does not upload repository contents.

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

Scan the current repository, including hidden files such as `.env`:

```bash
reposentinel
```

Scan a specific checkout and emit JSON:

```bash
reposentinel ../my-project --json
```

Exclude hidden files (not recommended for secret scanning):

```bash
reposentinel --exclude-hidden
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
| `github-token` | High | Classic and fine-grained GitHub token prefixes |
| `slack-token` | High | Slack token prefixes |
| `generic-secret-assignment` | High | Common credential assignments (API keys, tokens, passwords, database URLs, signing keys) with quoted or token-like unquoted values |
| `workflow-write-all` | Medium | Broad GitHub Actions write-all permissions |
| `workflow-pull-request-target` | High | Workflows using the privileged pull_request_target event, including block, list, and inline-list syntax |
| `workflow-content-write` | Medium | Workflows granting contents: write |
| `workflow-unpinned-action` | Medium | Third-party actions and reusable workflows not pinned to a full commit SHA |

## Safety and limitations

- Hidden files are scanned by default because credentials often live in dotfiles. Use `--exclude-hidden` only when you intentionally want to skip them.
- The scanner skips Git metadata, common virtual environments, generated/vendor directories, binary files, and files larger than 1 MB.
- Symlinked files and directories are not followed, preventing scans from escaping the requested repository tree.
- Secret matches are redacted in output; do not paste real credentials into issue reports.
- Pattern matching can produce false positives and cannot prove a repository is secret-free. Common environment placeholders such as `${NAME}`, `%NAME%`, and `<NAME>` are excluded from the generic assignment rule.
- Workflow checks are heuristic. Action pinning checks flag non-SHA refs such as version tags and branches; local actions, Docker actions, and expression-based references are outside this rule's scope. Review workflow syntax and context before changing anything.
- Pinning an action to a full commit SHA is more resistant to a moved tag, but maintainers should still review the pinned commit and update it deliberately.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, tests, and the pull request process. Please include safe, synthetic test fixtures—never real credentials.

## License

MIT
