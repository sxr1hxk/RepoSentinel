# Contributing

Thanks for helping improve this project.

## Development setup

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

Python 3.10 or newer is supported.

## Pull requests

- Keep changes focused and explain the user problem they solve.
- Add regression tests for bug fixes and tests for new behavior.
- Run the full test suite and Ruff before opening a pull request.
- Update the README when changing CLI behavior.
- Never commit real credentials, private data, or production logs.
- For security-sensitive changes, explain the threat model and any false-positive tradeoffs.

## Reporting bugs

Include the Python version, operating system, command used, expected behavior, actual behavior, and a minimal reproducible example. Redact secrets from logs and examples.

## Security issues

Please follow SECURITY.md rather than opening a public issue for a potentially exploitable vulnerability.
