# Duplicate Finder (Lightweight)

A lightweight Python CLI app to scan your drive for duplicate files and potential duplicate directories, then generate a report with **safe deletion suggestions**.

## What it does

- Recursively scans one or more folders.
- Finds duplicate files by:
  1. Grouping candidates by size
  2. Verifying content equality with SHA-256 hashes
- Optionally finds duplicate directories by comparing manifest signatures (relative path + file size + file hash).
- Produces:
  - Human-readable text report
  - Machine-readable JSON report
- Suggests what to keep/delete, but **never deletes anything automatically**.

## Requirements

- Python 3.10+
- No third-party packages

## Usage

```bash
python3 duplicate_finder.py ~/Documents ~/Downloads \
  --min-size 4096 \
  --json-output duplicate_report.json \
  --text-output duplicate_report.txt
```

### Common options

- `--min-size N`: only include files >= `N` bytes (default `1024`)
- `--follow-symlinks`: follow symlinked directories
- `--no-directory-check`: skip duplicate directory detection (faster)
- `--json-output PATH`: write JSON report
- `--text-output PATH`: write text report (otherwise prints to terminal)

## Example output summary

The text report includes:

- Total files scanned
- Number of duplicate groups
- Estimated reclaimable space
- For each duplicate group:
  - Suggested file to keep (newest)
  - Suggested files to delete

## Safety notes

- Review report suggestions before deleting anything.
- Keep at least one copy in each group.
- For important data, create a backup before cleanup.

## macOS tip

For a full-drive scan you may need to grant **Full Disk Access** to your terminal app in:

`System Settings -> Privacy & Security -> Full Disk Access`
