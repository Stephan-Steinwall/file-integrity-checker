from datetime import datetime, timezone
import getpass
import hashlib
import hmac
import json
import sys
from pathlib import Path


def hash_file(path):
    with open(path, "rb") as f:
        data = f.read()
    return hashlib.sha256(data).hexdigest()


def sign_file(path, key):
    with open(path, "rb") as f:
        data = f.read()
    return hmac.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest()


def build_baseline(folder):
    baseline = {}
    for path in Path(folder).rglob("*"):
        if path.is_file():
            baseline[str(path)] = hash_file(path)
    return baseline


def write_alert(event, path, severity):
    alert = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "file-integrity-checker",
        "event": event,
        "severity": severity,
        "path": str(path),
    }
    with open("alerts.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(alert) + "\n")


def compare(old, new):
    for path, new_hash in new.items():
        if path not in old:
            print(f"NEW {path}")
            write_alert("NEW", path, "medium")
        elif old[path] != new_hash:
            print(f"MODIFIED {path}")
            write_alert("MODIFIED", path, "high")

    for path in old:
        if path not in new:
            print(f"DELETED {path}")
            if "logs" in Path(path).parts:
                severity = "high"
            else:
                severity = "low"
            write_alert("DELETED", path, severity)


def main():
    if len(sys.argv) < 2:
        print("Usage: py fic.py [baseline|check]")
        return

    command = sys.argv[1]

    if command == "baseline":
        key = getpass.getpass("Passphrase: ")
        again = getpass.getpass("Repeat passphrase: ")
        if key != again:
            print("Passphrases do not match")
            return

        baseline = build_baseline("watched")
        with open("baseline.json", "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=4)

        sig = sign_file("baseline.json", key)
        with open("baseline.sig", "w", encoding="utf-8") as f:
            f.write(sig)
        print("saving baseline")

    elif command == "check":
        if not Path("baseline.json").exists() or not Path("baseline.sig").exists():
            print("Missing baseline.json or baseline.sig")
            write_alert("BASELINE_MISSING", "baseline.sig", "high")
            return

        key = getpass.getpass("Passphrase: ")
        expected_sig = Path("baseline.sig").read_text(encoding="utf-8").strip()
        actual_sig = sign_file("baseline.json", key)

        if not hmac.compare_digest(actual_sig, expected_sig):
            print("BASELINE TAMPERED")
            write_alert("BASELINE_TAMPERED", "baseline.json", "high")
            return

        with open("baseline.json", encoding="utf-8") as f:
            old = json.load(f)
        new = build_baseline("watched")
        compare(old, new)
    else:
        print(f"Unknown command: {command}")


if __name__ == "__main__":
    main()