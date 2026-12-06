#!/usr/bin/env python3

from libnmap.parser import NmapParser, NmapParserException
from xlsxwriter import Workbook
from datetime import datetime, timezone

import os.path
import sys

# Excel refuses cell strings longer than this; XlsxWriter silently drops them.
MAX_CELL_CHARS = 32767
TRUNCATION_MARKER = "\n[... truncated by nmap-converter: exceeds Excel cell limit ...]"

# Workbook options: never interpret scanned data (banners, PTR records, script
# output) as formulas or hyperlinks. Prevents formula/DDE injection.
WORKBOOK_OPTIONS = {"strings_to_formulas": False,
                    "strings_to_urls": False}


def _script_id(script):
    value = script.get("id", "") if isinstance(script, dict) else ""
    return value if isinstance(value, str) else ""


def _script_output(script):
    value = script.get("output", "") if isinstance(script, dict) else ""
    return value.strip() if isinstance(value, str) else ""


def _parse_confidence(value):
    try:
        return float(value) / 10
    except (TypeError, ValueError):
        return None


class HostModule():
    def __init__(self, host):
        self.host = next(iter(host.hostnames), "")
        self.ip = host.address
        self.port = ""
        self.protocol = ""
        self.status = ""
        self.service = ""
        self.tunnel = ""
        self.method = ""
        self.source = ""
        self.confidence = ""
        self.reason = ""
        self.product = ""
        self.version = ""
        self.extra = ""
        self.flagged = "N/A"
        self.notes = ""


class ServiceModule(HostModule):
    def __init__(self, host, service):
        super(ServiceModule, self).__init__(host)
        self.port = service.port
        self.protocol = service.protocol
        self.status = service.state
        self.service = service.service
        self.tunnel = service.tunnel
        self.method = service.service_dict.get("method", "")
        self.source = "scanner"
        self.confidence = _parse_confidence(service.service_dict.get("conf", "0"))
        self.reason = service.reason
        self.product = service.service_dict.get("product", "")
        self.version = service.service_dict.get("version", "")
        self.extra = service.service_dict.get("extrainfo", "")


class HostScriptModule(HostModule):
    def __init__(self, host, script):
        super(HostScriptModule, self).__init__(host)
        self.method = _script_id(script)
        self.source = "script"
        self.extra = _script_output(script)


class ServiceScriptModule(ServiceModule):
    def __init__(self, host, service, script):
        super(ServiceScriptModule, self).__init__(host, service)
        self.source = "script"
        self.method = _script_id(script)
        self.extra = _script_output(script)


def _tgetattr(object, name, default=None):
    try:
        return getattr(object, name, default)
    except Exception:
        return default


def _format_timestamp(value):
    try:
        return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%d %H:%M:%S (UTC)")
    except (TypeError, ValueError, OverflowError, OSError):
        return "N/A"


def write_cell(sheet, row, col, value, cell_format=None):
    """Write a value, always storing text as a literal string."""
    if value is None:
        sheet.write_blank(row, col, None, cell_format)
    elif isinstance(value, str):
        if len(value) > MAX_CELL_CHARS:
            print("[!] Truncated cell {} at row {} ({} chars)".format(col + 1, row + 1, len(value)),
                  file=sys.stderr)
            value = value[:MAX_CELL_CHARS - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER
        sheet.write_string(row, col, value, cell_format)
    else:
        sheet.write(row, col, value, cell_format)


def write_header(workbook, sheet, header):
    for idx, item in enumerate(header):
        write_cell(sheet, 0, idx, item, workbook.myformats["fmt_bold"])


def generate_summary(workbook, sheet, report):
    summary_header = ["Scan", "Command", "Version", "Scan Type", "Started", "Completed", "Hosts Total", "Hosts Up", "Hosts Down"]
    summary_body = {"Scan": lambda report: _tgetattr(report, 'basename', 'N/A'),
                    "Command": lambda report: _tgetattr(report, 'commandline', 'N/A'),
                    "Version": lambda report: _tgetattr(report, 'version', 'N/A'),
                    "Scan Type": lambda report: _tgetattr(report, 'scan_type', 'N/A'),
                    "Started": lambda report: _format_timestamp(_tgetattr(report, 'started', 0)),
                    "Completed": lambda report: _format_timestamp(_tgetattr(report, 'endtime', 0)),
                    "Hosts Total": lambda report: _tgetattr(report, 'hosts_total', 'N/A'),
                    "Hosts Up": lambda report: _tgetattr(report, 'hosts_up', 'N/A'),
                    "Hosts Down": lambda report: _tgetattr(report, 'hosts_down', 'N/A')}

    write_header(workbook, sheet, summary_header)

    row = sheet.lastrow + 1
    for idx, item in enumerate(summary_header):
        write_cell(sheet, row, idx, summary_body[item](report))

    sheet.lastrow = row


def generate_hosts(workbook, sheet, report):
    hosts_header = ["Host", "PTR", "IP", "Status", "Services", "OS"]
    hosts_body = {"Host": lambda host: next(iter(host.hostnames), ""),
                  "PTR": lambda host: str(host.hostnames),
                  "IP": lambda host: host.address,
                  "Status": lambda host: host.status,
                  "Services": lambda host: len(host.services),
                  "OS": lambda host: os_class_string(host.os_class_probabilities())}

    sheet.autofilter(0, 0, 0, len(hosts_header) - 1)
    sheet.freeze_panes(1, 0)
    write_header(workbook, sheet, hosts_header)

    row = sheet.lastrow
    for host in report.hosts:
        for idx, item in enumerate(hosts_header):
            write_cell(sheet, row + 1, idx, hosts_body[item](host))
        row += 1

    sheet.lastrow = row


def generate_results(workbook, sheet, report):
    results_header = ["Host", "IP", "Port", "Protocol", "Status", "Service", "Tunnel", "Source", "Method", "Confidence", "Reason", "Product", "Version", "Extra", "Flagged", "Notes"]
    results_body = {"Host": lambda module: module.host,
                    "IP": lambda module: module.ip,
                    "Port": lambda module: module.port,
                    "Protocol": lambda module: module.protocol,
                    "Status": lambda module: module.status,
                    "Service": lambda module: module.service,
                    "Tunnel": lambda module: module.tunnel,
                    "Source": lambda module: module.source,
                    "Method": lambda module: module.method,
                    "Confidence": lambda module: module.confidence,
                    "Reason": lambda module: module.reason,
                    "Product": lambda module: module.product,
                    "Version": lambda module: module.version,
                    "Extra": lambda module: module.extra,
                    "Flagged": lambda module: module.flagged,
                    "Notes": lambda module: module.notes}

    results_format = {"Confidence": workbook.myformats["fmt_conf"]}

    def write_module(row, module):
        for idx, item in enumerate(results_header):
            write_cell(sheet, row, idx, results_body[item](module), results_format.get(item, None))

    sheet.autofilter(0, 0, 0, len(results_header) - 1)
    sheet.freeze_panes(1, 0)

    print("[+] Processing {}".format(report.summary))
    write_header(workbook, sheet, results_header)

    first_row = sheet.lastrow + 1
    row = sheet.lastrow
    for host in report.hosts:
        print("[+] Processing {}".format(host))

        for script in host.scripts_results:
            row += 1
            write_module(row, HostScriptModule(host, script))

        for service in host.services:
            row += 1
            write_module(row, ServiceModule(host, service))

            for script in service.scripts_results:
                row += 1
                write_module(row, ServiceScriptModule(host, service, script))

    if row >= first_row:
        flagged_col = results_header.index("Flagged")
        sheet.data_validation(first_row, flagged_col, row, flagged_col,
                              {"validate": "list", "source": ["Y", "N", "N/A"]})
    sheet.lastrow = row


def setup_workbook_formats(workbook):
    formats = {"fmt_bold": workbook.add_format({"bold": True}),
               "fmt_conf": workbook.add_format()}

    formats["fmt_conf"].set_num_format("0%")
    return formats


def os_class_string(os_class_array):
    return " | ".join(["{0} ({1}%)".format(os_string(osc), osc.accuracy) for osc in os_class_array])


def os_string(os_class):
    rval = "{0}, {1}".format(os_class.vendor, os_class.osfamily)
    if os_class.osgen:
        rval += "({0})".format(os_class.osgen)
    return rval


def main(reports, workbook):
    sheets = {"Summary": generate_summary,
              "Hosts": generate_hosts,
              "Results": generate_results}

    workbook.myformats = setup_workbook_formats(workbook)

    for sheet_name, sheet_func in sheets.items():
        sheet = workbook.add_worksheet(sheet_name)
        sheet.lastrow = 0
        for report in reports:
            sheet_func(workbook, sheet, report)
    workbook.close()


def create_workbook(path):
    return Workbook(path, WORKBOOK_OPTIONS)


def load_report(path):
    try:
        return NmapParser.parse_fromfile(path)
    except NmapParserException:
        return NmapParser.parse_fromfile(path, incomplete=True)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("-o", "--output", metavar="XLSX", required=True, help="path to xlsx output")
    parser.add_argument("-f", "--force", action="store_true", help="overwrite the output file if it exists")
    parser.add_argument("reports", metavar="XML", nargs="+", help="path to nmap xml report")
    args = parser.parse_args()

    if os.path.exists(args.output) and not args.force:
        parser.error("{} already exists, use --force to overwrite".format(args.output))

    try:
        import defusedxml  # noqa: F401  (python-libnmap uses it when available)
    except ImportError:
        print("[!] defusedxml is not installed: XML reports are parsed without hardening. "
              "Install it with 'pip install -r requirements.txt'.", file=sys.stderr)

    reports = []
    for path in args.reports:
        try:
            parsed = load_report(path)
        except Exception as ex:
            sys.exit("[-] Failed to parse {}: {}".format(path, ex))

        parsed.basename = os.path.basename(path)
        reports.append(parsed)

    workbook = create_workbook(args.output)
    main(reports, workbook)
