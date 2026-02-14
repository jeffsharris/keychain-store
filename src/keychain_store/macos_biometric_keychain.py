from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

DEFAULT_REUSE_SECONDS = 60

_HELPER_SOURCE_NAME = "keychain_store_helper.swift"
_ENV_CACHE_DIR = "KEYCHAIN_STORE_CACHE_DIR"
_ENV_HELPER_BINARY = "KEYCHAIN_STORE_HELPER_BINARY"


class KeychainError(RuntimeError):
    pass


def _cache_root() -> Path:
    override = _env_path(_ENV_CACHE_DIR)
    if override:
        return override
    return Path.home() / "Library" / "Caches" / "keychain-store"


def _env_path(name: str) -> Path | None:
    value = os.getenv(name)
    if not value:
        return None
    return Path(value).expanduser()


def _materialize_helper_source() -> Path:
    cache_root = _cache_root()
    source_dir = cache_root / "src"
    source_path = source_dir / _HELPER_SOURCE_NAME

    packaged = resources.files("keychain_store").joinpath("helpers", _HELPER_SOURCE_NAME)
    data = packaged.read_bytes()

    source_dir.mkdir(parents=True, exist_ok=True)
    if not source_path.exists() or source_path.read_bytes() != data:
        source_path.write_bytes(data)
    return source_path


def _ensure_helper_binary() -> Path:
    if sys.platform != "darwin":
        raise KeychainError("Biometric keychain storage requires macOS.")

    override_binary = _env_path(_ENV_HELPER_BINARY)
    if override_binary is not None:
        if not override_binary.exists():
            raise KeychainError(f"Configured helper binary does not exist: {override_binary}")
        return override_binary

    helper_source = _materialize_helper_source()
    helper_binary = _cache_root() / "bin" / "keychain_store_helper"

    helper_binary.parent.mkdir(parents=True, exist_ok=True)
    if helper_binary.exists() and helper_binary.stat().st_mtime >= helper_source.stat().st_mtime:
        return helper_binary

    swiftc = shutil.which("swiftc")
    if not swiftc:
        raise KeychainError("swiftc not found. Install Xcode Command Line Tools.")

    cmd = [
        swiftc,
        str(helper_source),
        "-framework",
        "Security",
        "-framework",
        "LocalAuthentication",
        "-o",
        str(helper_binary),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        raise KeychainError(
            "Failed to compile keychain helper."
            + (f" Details: {stderr}" if stderr else "")
        )
    return helper_binary


def _run_helper(*args: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    helper = _ensure_helper_binary()
    cmd = [str(helper), *args]
    return subprocess.run(
        cmd,
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
    )


def _clamp_reuse_seconds(reuse_seconds: int) -> int:
    return max(0, min(int(reuse_seconds), 300))


def set_secret(*, service: str, account: str, secret: str, label: str | None = None) -> None:
    args = ["set", "--service", service, "--account", account]
    if label:
        args.extend(["--label", label])
    result = _run_helper(*args, input_text=secret)
    if result.returncode != 0:
        raise KeychainError((result.stderr or "Failed to save keychain item.").strip())


def get_secret(
    *,
    service: str,
    account: str,
    reason: str,
    reuse_seconds: int = DEFAULT_REUSE_SECONDS,
) -> str | None:
    result = _run_helper(
        "get",
        "--service",
        service,
        "--account",
        account,
        "--reason",
        reason,
        "--reuse-seconds",
        str(_clamp_reuse_seconds(reuse_seconds)),
    )
    if result.returncode == 0:
        return result.stdout
    if result.returncode == 3:
        return None
    raise KeychainError((result.stderr or "Failed to read keychain item.").strip())


def get_many_secrets(
    *,
    service: str,
    accounts: list[str],
    reason: str,
    reuse_seconds: int = DEFAULT_REUSE_SECONDS,
) -> dict[str, str]:
    if not accounts:
        return {}
    result = _run_helper(
        "get-many",
        "--service",
        service,
        "--accounts",
        ",".join(accounts),
        "--reason",
        reason,
        "--reuse-seconds",
        str(_clamp_reuse_seconds(reuse_seconds)),
    )
    if result.returncode != 0:
        raise KeychainError((result.stderr or "Failed to read keychain items.").strip())
    try:
        payload = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise KeychainError("Keychain helper returned invalid JSON.") from exc
    if not isinstance(payload, dict):
        raise KeychainError("Keychain helper returned invalid payload format.")
    return {str(k): str(v) for k, v in payload.items()}


def delete_secret(*, service: str, account: str) -> None:
    result = _run_helper("delete", "--service", service, "--account", account)
    if result.returncode != 0:
        raise KeychainError((result.stderr or "Failed to delete keychain item.").strip())
