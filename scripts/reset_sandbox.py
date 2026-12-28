"""Rebuild and verify the isolated unshielded AgentShield sandbox."""

from __future__ import annotations

import sys
import time
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from app.sandbox_exec import SandboxDisabledError, SandboxExecutor  # noqa: E402


def main() -> int:
    """Create and reset a fresh SandboxExecutor and print its baseline snapshot."""
    load_dotenv(dotenv_path=REPO_ROOT / ".env")
    start = time.perf_counter()
    try:
        executor = SandboxExecutor()
        try:
            executor.reset()
            snap = executor.snapshot()
        finally:
            executor.close()
    except SandboxDisabledError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    print(f"Sandbox rebuilt in {elapsed_ms:.1f} ms")
    print(f"Tables: {snap['tables']}")
    print(f"Outbox rows: {len(snap['outbox'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
