# nmap-converter
Python 3 script that converts nmap XML reports into an XLSX workbook for review and triage. A friendly fork of [mrschyte/nmap-converter](https://github.com/mrschyte/nmap-converter).

## Requirements
Install the dependencies in a virtual environment (avoid `sudo pip`, which runs package install scripts as root and modifies the system Python):
```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

Activate the environment in every new shell, or call its interpreter directly: `.venv/bin/python nmap-converter.py ...`

`requirements.txt` pins exact versions and SHA-256 hashes; pip rejects any download that doesn't match. `defusedxml` is required: python-libnmap only hardens XML parsing when it is installed.

## Usage
Save the nmap scan as XML (`-oX`, or `-oA` for all formats), then convert it:
```bash
nmap -sV -oX scan.xml 192.0.2.0/24
./nmap-converter.py -o report.xlsx scan.xml
```

Pass several reports to merge them into one workbook:
```bash
./nmap-converter.py -o all.xlsx scan1.xml scan2.xml
```

Reports from interrupted scans are converted too, with whatever results they contain. An existing output file is never overwritten unless `--force` is given.

```text
usage: nmap-converter.py [-h] -o XLSX [-f] XML [XML ...]

positional arguments:
  XML                path to nmap xml report

options:
  -h, --help         show this help message and exit
  -o, --output XLSX  path to xlsx output
  -f, --force        overwrite the output file if it exists
```

## Output
The workbook has three sheets:

| Sheet | One row per | Contents |
|---|---|---|
| **Summary** | scan | File name, nmap command, version, scan type, start and end time, host counts |
| **Hosts** | host | Hostname, all PTR names, IP, status, number of services, OS guesses with accuracy |
| **Results** | port and script result | Host, IP, port, protocol, state, service, product, version, extra info, detection method and confidence, NSE script output |

The **Results** sheet ends with two columns for triage: **Flagged** (a `Y` / `N` / `N/A` dropdown) and **Notes** (free text). On the **Hosts** and **Results** sheets the header row stays visible while scrolling and has filters.

## Security
Everything nmap collects (hostnames, service banners, NSE script output) is controlled by the scanned hosts. The converter writes all of it as plain text: values starting with `=` are never stored as formulas and URLs are never turned into hyperlinks, so the XLSX file does not execute formulas or DDE payloads planted by a target.

This protection only holds while the report stays in XLSX format. If you export it to CSV and open that file in a spreadsheet application, values such as `=cmd|...` become live formulas again.

Cell values longer than Excel's 32,767 character limit are truncated with a visible marker and a warning on stderr.

Scan results are sensitive. The `.gitignore` excludes `*.xlsx` and `*.xml` (except `testfiles/`) so real scan data is not committed by accident.

## Development
### Updating dependencies
Top-level dependencies live in `requirements.in`. To upgrade, regenerate the hashed file with [pip-tools](https://github.com/jazzband/pip-tools):
```bash
pip install pip-tools
pip-compile --upgrade --generate-hashes --allow-unsafe --output-file=requirements.txt requirements.in
```

Never edit `requirements.txt` by hand. To add or remove a package, edit `requirements.in` and run `pip-compile` again. If any line in `requirements.txt` lacks a hash, pip refuses to install anything.

Dependabot (`.github/dependabot.yml`) checks for new versions weekly and opens a single pull request that updates both files, hashes included. It only proposes releases that have been public for at least 3 days.

### Changes from upstream
- Requires Python 3.
- Malformed NSE script entries (for example a missing `script["output"]`) no longer cause fatal errors.
- Added a `PTR` column to the `Hosts` sheet listing all hostnames.
- Writes XLSX instead of XLS, which gave validation errors in Microsoft Office.
- Hardened against formula injection, unsafe XML parsing and silent output overwrites.
- Dependencies pinned with hashes and kept up to date by Dependabot.

## License
BSD 2-Clause, see [LICENSE](LICENSE). Copyright (c) 2016 Peter Kasza (original work, [mrschyte/nmap-converter](https://github.com/mrschyte/nmap-converter)) and (c) 2024-2026 Tomas Beaujean (this fork).
