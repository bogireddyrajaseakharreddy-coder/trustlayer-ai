"""Rotate the admin and reviewer keys in backend/.env.

Usage (from the repository root):
    python scripts/rotate_keys.py

New keys are written straight into backend/.env and are never printed.
Copy one to the clipboard on macOS when you need it:
    grep '^TRUSTLAYER_ADMIN_KEY=' backend/.env | cut -d= -f2 | pbcopy
    grep '^TRUSTLAYER_REVIEWER_KEYS=' backend/.env | cut -d: -f2 | pbcopy

After rotating: restart the server, and update any Salesforce External Credential
(TrustLayer Reviewer → Reviewer → ApiKey) that used the old reviewer key.
"""
import re
import secrets
import sys
from pathlib import Path

ENV = Path(__file__).resolve().parent.parent / "backend" / ".env"


def new_key() -> str:
    return secrets.token_urlsafe(32)


def rotate(text: str) -> tuple[str, int, list[str]]:
    names: list[str] = []

    def reviewers(match: re.Match) -> str:
        entries = []
        for part in match.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            name = part.split(":", 1)[0].strip() or "alice"
            names.append(name)
            entries.append(f"{name}:{new_key()}")
        if not entries:
            names.append("alice")
            entries.append(f"alice:{new_key()}")
        return "TRUSTLAYER_REVIEWER_KEYS=" + ",".join(entries)

    text, n_admin = re.subn(r"(?m)^TRUSTLAYER_ADMIN_KEY=.*$", lambda m: "TRUSTLAYER_ADMIN_KEY=" + new_key(), text)
    text, n_rev = re.subn(r"(?m)^TRUSTLAYER_REVIEWER_KEYS=(.*)$", reviewers, text)
    return text, n_admin + n_rev, names


def main() -> int:
    if not ENV.exists():
        print(f"{ENV} not found. Copy .env.example to backend/.env first.")
        return 1
    text, count, names = rotate(ENV.read_text())
    if count == 0:
        print("No TRUSTLAYER_ADMIN_KEY or TRUSTLAYER_REVIEWER_KEYS line found; nothing changed.")
        return 1
    ENV.write_text(text)
    print(f"Rotated admin key and reviewer keys for: {', '.join(names) or '-'}")
    print("Restart the server and update Salesforce credentials that used the old keys.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
