from pathlib import Path

from reposentinel.scanner import scan_repository, scan_secrets, scan_workflows


def test_detects_aws_key_without_printing_full_value(tmp_path: Path):
    secret = "AKIAABCDEFGHIJKLMNOP"
    (tmp_path / "settings.py").write_text(f'AWS_KEY = "{secret}"')
    findings = scan_secrets(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule == "aws-access-key"
    assert secret not in findings[0].evidence


def test_skips_git_and_venv_directories(tmp_path: Path):
    for folder in (".git", ".venv", "node_modules"):
        directory = tmp_path / folder
        directory.mkdir()
        (directory / "leak.txt").write_text('password = "super-secret-value"')
    assert scan_secrets(tmp_path) == []


def test_ignores_binary_files(tmp_path: Path):
    (tmp_path / "binary.dat").write_bytes(b"\\x00password = 'super-secret-value'")
    assert scan_secrets(tmp_path) == []


def test_detects_risky_workflow_permissions(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "nested"
    workflow.mkdir(parents=True)
    (workflow / "ci.yml").write_text(
        "permissions: write-all\\n"
        "on: pull_request_target:\\n"
        "  contents: write\\n"
    )
    findings = scan_workflows(tmp_path)
    assert {item.rule for item in findings} == {
        "workflow-write-all", "workflow-pull-request-target", "workflow-content-write"
    }


def test_detects_mutable_action_and_reusable_workflow_refs(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "steps:\\n"
        "  - uses: actions/checkout@v4\\n"
        "  - uses: owner/repo/.github/workflows/build.yml@main\\n"
        "  - uses: actions/setup-python@1234567890abcdef1234567890abcdef12345678\\n"
    )
    findings = [item for item in scan_workflows(tmp_path) if item.rule == "workflow-unpinned-action"]
    assert len(findings) == 2
    assert findings[0].evidence == "actions/checkout@v4"
    assert findings[1].evidence == "owner/repo/.github/workflows/build.yml@main"


def test_ignores_local_docker_and_sha_pinned_actions(tmp_path: Path):
    workflow = tmp_path / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "steps:\\n"
        "  - uses: ./ .github/actions/local\\n"
        "  - uses: docker://alpine:3.20\\n"
        "  - uses: actions/checkout@1234567890abcdef1234567890abcdef12345678\\n"
    )
    assert not [item for item in scan_workflows(tmp_path) if item.rule == "workflow-unpinned-action"]


def test_missing_path_raises():
    import pytest
    with pytest.raises(FileNotFoundError):
        scan_repository("definitely-not-a-real-repository-path")


def test_dotfiles_are_scanned_by_default(tmp_path: Path):
    (tmp_path / ".env").write_text('password="top-secret-password"')
    assert len(scan_secrets(tmp_path)) == 1
    assert scan_secrets(tmp_path, include_hidden=False) == []


def test_symlinked_files_are_not_followed(tmp_path: Path):
    outside = tmp_path.parent / "outside-secret.txt"
    outside.write_text('password="secret-outside-repository"')
    (tmp_path / "linked.txt").symlink_to(outside)
    assert scan_secrets(tmp_path) == []


def test_symlinked_directories_are_not_traversed(tmp_path: Path):
    outside = tmp_path.parent / "outside-dir"
    outside.mkdir()
    (outside / "leak.txt").write_text('password="secret-outside-repository"')
    (tmp_path / "linked-dir").symlink_to(outside, target_is_directory=True)
    assert scan_secrets(tmp_path) == []
