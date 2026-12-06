# nmap-converter
[![CI](https://github.com/mebibite/nmap-converter/actions/workflows/ci.yml/badge.svg)](https://github.com/mebibite/nmap-converter/actions/workflows/ci.yml)

Converts nmap XML reports to an XLSX workbook for review and triage. A friendly fork of [mrschyte/nmap-converter](https://github.com/mrschyte/nmap-converter).

## Installation
Requires Python 3.11 or later.

Clone the repository and install the dependencies in a virtual environment (avoid `sudo pip`, which runs package install scripts as root and modifies the system Python):
```bash
git clone https://github.com/mebibite/nmap-converter.git
cd nmap-converter
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Usage
Save the nmap scan as XML with `-oX scan.xml`, or with `-oA scan`, which writes `scan.xml`, `scan.nmap` and `scan.gnmap`. Then convert it.

The examples below assume the virtual environment is active. Activate it in every new shell, or call its interpreter directly: `.venv/bin/python nmap-converter.py ...`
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
| Summary | scan | File name, nmap command, version, scan type, start and end time, host counts |
| Hosts | host | Hostname, all PTR names, IP, status, number of services, OS guesses with accuracy |
| Results | port and script result | Host, IP, port, protocol, state, service, product, version, extra info, detection method and confidence, NSE script output |

The Results sheet ends with two columns for triage: Flagged (a `Y` / `N` / `N/A` dropdown) and Notes (free text). On the Hosts and Results sheets the header row stays visible while scrolling and has filters.

Cell values longer than Excel's 32,767 character limit are truncated with a visible marker and a warning on stderr.

## Security
Everything nmap collects (hostnames, service banners, NSE script output) is controlled by the scanned hosts. The converter writes all of it as plain text: values starting with `=` are never stored as formulas and URLs are never turned into hyperlinks, so the XLSX file does not execute formulas or DDE payloads planted by a target.

This protection only holds while the report stays in XLSX format. If you export it to CSV and open that file in a spreadsheet application, values such as `=cmd|...` become live formulas again.

Reports are parsed with `defusedxml`, which rejects entity expansion attacks. It is required: python-libnmap only hardens XML parsing when it is installed.

`requirements.txt` pins exact versions and SHA-256 hashes; pip rejects any download that doesn't match.

Scan results are sensitive. The `.gitignore` excludes `*.xlsx` and `*.xml` (except `testfiles/`) so real scan data is not committed by accident.

## Development
### Tests
The test suite only needs the standard library and the pinned dependencies:
```bash
python -m unittest discover -s tests -v
```

The tests run the converter end to end and inspect the generated workbook: the sample report in `testfiles/`, hostile input (formula, DDE and URL payloads, oversized script output, malformed fields), entity expansion attacks, merged reports, interrupted scans and the command line options.

GitHub Actions (`.github/workflows/ci.yml`) runs the tests on Python 3.11 to 3.14 for every pull request and every push to `master`, including Dependabot's pull requests. Only merge a Dependabot pull request once its checks pass.

### Updating dependencies
Top-level dependencies live in `requirements.in`. To upgrade, regenerate the hashed file with [pip-tools](https://github.com/jazzband/pip-tools):
```bash
pip install pip-tools
pip-compile --upgrade --generate-hashes --allow-unsafe --output-file=requirements.txt requirements.in
```

Never edit `requirements.txt` by hand. To add or remove a package, edit `requirements.in` and run `pip-compile` again. If any line in `requirements.txt` lacks a hash, pip refuses to install anything.

Dependabot (`.github/dependabot.yml`) checks for new versions weekly and opens a single pull request that updates both files, hashes included. It does the same for the GitHub Actions used by CI, which are pinned to full commit SHAs. It only proposes releases that have been public for at least 3 days.

### Changes from upstream
- Requires Python 3.11 or later.
- Malformed NSE script entries (for example a missing `script["output"]`) no longer cause fatal errors.
- Added a `PTR` column to the `Hosts` sheet listing all hostnames.
- Writes XLSX instead of XLS, which gave validation errors in Microsoft Office.
- Hardened against formula injection, unsafe XML parsing and silent output overwrites (`--force` is needed to replace an existing file).
- Dependencies pinned with hashes and kept up to date by Dependabot.
- End-to-end test suite, run by GitHub Actions on every pull request and push.

## License
BSD 2-Clause, see [LICENSE](LICENSE). Copyright (c) 2016 Peter Kasza (original work, [mrschyte/nmap-converter](https://github.com/mrschyte/nmap-converter)) and (c) 2024-2026 Tomas Beaujean (this fork).
