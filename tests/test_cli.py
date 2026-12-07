import json

from reposentinel.cli import main


def test_json_report_and_exit_code(tmp_path, capsys):
    token = "ghp_" + "abcdefghijklmnopqrstuvwxyz123456"
    (tmp_path / "app.py").write_text(f'token = "{token}"')
    assert main([str(tmp_path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["high"] == 1


def test_clean_repo_returns_zero(tmp_path, capsys):
    (tmp_path / "app.py").write_text("print('hello')\\n")
    assert main([str(tmp_path)]) == 0
    assert "0 finding" in capsys.readouterr().out


def test_exclude_hidden_skips_dotfiles(tmp_path, capsys):
    assignment = "pass" + 'word="top-secret-password"'
    (tmp_path / ".env").write_text(assignment)
    assert main([str(tmp_path), "--exclude-hidden"]) == 0
    assert "0 finding" in capsys.readouterr().out
