# File Integrity Checker

## Summary

A Python command-line tool that detects changed, new and deleted files by comparing SHA-256 hashes against a signed baseline. I built it as a hands-on learning project, to understand how the file integrity monitoring used by SOC teams works.

## How it works

- **Baseline:** hashes every file under `watched/` with SHA-256 and saves the results to `baseline.json`.
- **Signing:** creates an HMAC-SHA256 signature of `baseline.json` from a passphrase and saves it to `baseline.sig`. The passphrase is entered twice and is never saved.
- **Check:** verifies the signature first, then compares the current files with the baseline and reports `NEW`, `MODIFIED` and `DELETED` files.
- **Alerts:** adds one JSON object per event to `alerts.jsonl`, with a UTC timestamp, source, event, severity and path.

| Event | Severity |
| --- | --- |
| `MODIFIED` | high |
| `NEW` | medium |
| `DELETED` | low, or high inside a `logs` folder |
| `BASELINE_TAMPERED` | high |
| `BASELINE_MISSING` | high |

##How to run it

You need Python 3 and no extra packages. Put the files you want to protect in a folder called `watched`, next to `fic.py`.

```powershell
# Create or refresh the signed baseline
py fic.py baseline

# Check the files and save any alerts
py fic.py check

# View the alerts as a table
Get-Content alerts.jsonl | ForEach-Object { $_ | ConvertFrom-Json } | Format-Table
```

## Tests

I ran these on my own Windows PC.

| Test | Expected | Result |
| --- | --- | --- |
| Change `config.txt` | `MODIFIED`, high | As expected |
| Add `backdoor.txt` | `NEW`, medium | As expected |
| Delete `logs\app.txt` | `DELETED`, high | As expected |
| Save a new baseline with the wrong passphrase | `BASELINE_TAMPERED`, high | As expected |
| Delete `baseline.sig` | `BASELINE_MISSING`, high | As expected |

## What an analyst does next

1. Look for `BASELINE_TAMPERED` or `BASELINE_MISSING` first. If the baseline can't be trusted, neither can the file results. Rule out a mistyped passphrase.
2. For `MODIFIED` files, compare the file with a backup and look for an approved change.
3. For `NEW` files, check who created the file and look up its hash.
4. For `DELETED` logs, check whether log rotation explains it. If not, treat it as possible evidence removal and escalate.

## Limitations

- An attacker with full control of the PC can edit `alerts.jsonl`, change `fic.py` or capture the passphrase. A production setup would send alerts to another machine and keep the signing key out of the local user's reach.
- It only checks when someone runs it, so it can miss a file that is changed and then changed back.
- A mistyped passphrase looks the same as a tampered baseline.
- A renamed file is reported as one deleted file and one new file.
- It stores hashes, not contents, so it shows that a file changed but not what changed.

## What I learned

TODO: write two or three sentences yourself.
