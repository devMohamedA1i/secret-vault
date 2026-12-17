"""CLI for sys-secret-vault."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path

from . import __version__
from .core import SecretVault


def build_parser():
    p = argparse.ArgumentParser(prog="sys-secret-vault", description="Encrypted secret vault demo.")
    p.add_argument("--vault", default=None)
    p.add_argument("--password-env", default="VAULT_PASSWORD")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    password = os.environ.get(args.password_env, "demo-password")
    vault_path = args.vault or str(Path(tempfile.gettempdir()) / "secret-demo.db")
    with SecretVault(vault_path, password) as vault:
        vault.set("api_key", "sk-demo-value")
        result = {"names": vault.list_names(), "value": vault.get("api_key")}
    print(json.dumps(result, indent=2) if args.json else result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
