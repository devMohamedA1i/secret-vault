import json

from sys_secret_vault import SecretVault, decrypt_value, derive_key, encrypt_value
from sys_secret_vault.cli import main


def test_encrypt_roundtrip_and_wrong_key():
    key = derive_key("correct horse", b"0123456789abcdef", iterations=1000)
    blob = encrypt_value("top secret", key)
    assert decrypt_value(blob, key) == "top secret"
    wrong = derive_key("wrong", b"0123456789abcdef", iterations=1000)
    import pytest

    with pytest.raises(ValueError):
        decrypt_value(blob, wrong)


def test_vault_persistence(tmp_path):
    path = tmp_path / "vault.db"
    with SecretVault(path, "pw-123") as vault:
        vault.set("api_key", "sk-live-42")
        assert vault.get("api_key") == "sk-live-42"
        assert vault.list_names() == ["api_key"]
    with SecretVault(path, "pw-123") as reopened:
        assert reopened.get("api_key") == "sk-live-42"


def test_cli(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VAULT_PASSWORD", "cli-pw")
    vault = str(tmp_path / "cli-vault.db")
    assert main(["--vault", vault, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["names"] == ["api_key"]
