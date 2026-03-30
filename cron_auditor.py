#!/usr/bin/env python3

import argparse
import sys
import os
import subprocess
import re
import stat
from pathlib import Path

try:
    from colorama import Fore, Style, init
    init()
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''


def get_user_crontabs():
    entries = []
    try:
        result = subprocess.run(['crontab', '-l'], capture_output=True, text=True)
        if result.returncode == 0:
            user = os.environ.get('USER', 'unknown')
            for line in result.stdout.splitlines():
                line = line.strip()
                if line and not line.startswith('#'):
                    entries.append({'source': f'crontab ({user})', 'user': user, 'entry': line, 'risk': 'low'})
    except Exception:
        pass

    for spool in ['/var/spool/cron/crontabs', '/var/spool/cron']:
        if os.path.exists(spool):
            try:
                for username in os.listdir(spool):
                    filepath = os.path.join(spool, username)
                    if os.path.isfile(filepath):
                        try:
                            with open(filepath, 'r') as f:
                                for line in f:
                                    line = line.strip()
                                    if line and not line.startswith('#'):
                                        risk = 'medium' if username == 'root' else 'low'
                                        entries.append({'source': f'/var/spool/cron ({username})', 'user': username, 'entry': line, 'risk': risk})
                        except PermissionError:
                            entries.append({'source': f'/var/spool/cron ({username})', 'user': username, 'entry': '[permission denied]', 'risk': 'unknown'})
            except PermissionError:
                pass
    return entries


def get_system_crontabs():
    entries = []
    skip_prefixes = ('SHELL=', 'PATH=', 'MAILTO=', 'HOME=', 'LOGNAME=')

    for filepath in ['/etc/crontab']:
        if os.path.exists(filepath):
            try:
                with open(filepath, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith('#') and not any(line.startswith(p) for p in skip_prefixes):
                            entries.append({'source': filepath, 'user': 'root', 'entry': line, 'risk': 'medium'})
            except PermissionError:
                pass

    if os.path.exists('/etc/cron.d'):
        try:
            for fn in os.listdir('/etc/cron.d'):
                fp = os.path.join('/etc/cron.d', fn)
                if os.path.isfile(fp):
                    try:
                        with open(fp, 'r') as f:
                            for line in f:
                                line = line.strip()
                                if line and not line.startswith('#') and not any(line.startswith(p) for p in skip_prefixes):
                                    entries.append({'source': fp, 'user': 'root', 'entry': line, 'risk': 'medium'})
                    except PermissionError:
                        pass
        except PermissionError:
            pass

    for period in ['hourly', 'daily', 'weekly', 'monthly']:
        dirname = f'/etc/cron.{period}'
        if os.path.exists(dirname):
            try:
                for fn in os.listdir(dirname):
                    fp = os.path.join(dirname, fn)
                    if os.path.isfile(fp):
                        entries.append({'source': fp, 'user': 'root', 'entry': f'[runs {period}] {fn}', 'risk': 'low'})
            except PermissionError:
                pass
    return entries


def get_systemd_timers():
    entries = []
    try:
        result = subprocess.run(['systemctl', 'list-timers', '--all', '--no-pager', '--no-legend'], capture_output=True, text=True)
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                line = line.strip()
                if line:
                    entries.append({'source': 'systemd timer', 'user': 'system', 'entry': line, 'risk': 'low'})
    except Exception:
        pass
    return entries


def get_at_jobs():
    entries = []
    try:
        result = subprocess.run(['atq'], capture_output=True, text=True)
        if result.returncode == 0 and result.stdout.strip():
            for line in result.stdout.splitlines():
                if line.strip():
                    entries.append({'source': 'at queue', 'user': '?', 'entry': line.strip(), 'risk': 'low'})
    except FileNotFoundError:
        pass
    return entries


def max_risk(current, new):
    levels = {'unknown': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
    return new if levels.get(new, 0) > levels.get(current, 0) else current


def analyze_risks(entries):
    for entry in entries:
        line = entry['entry']
        if entry['user'] == 'root':
            entry['risk'] = max_risk(entry['risk'], 'medium')
            entry.setdefault('warnings', []).append('runs as root')

        suspicious = [
            (r'curl\s.*\|\s*(?:bash|sh)', 'pipes curl to shell'),
            (r'wget\s.*\|\s*(?:bash|sh)', 'pipes wget to shell'),
            (r'/tmp/', 'references /tmp'),
            (r'chmod\s+777', 'sets 777 permissions'),
            (r'nc\s+-l', 'netcat listener'),
            (r'base64\s+-d', 'decodes base64'),
        ]
        for pattern, warning in suspicious:
            if re.search(pattern, line, re.IGNORECASE):
                entry['risk'] = max_risk(entry['risk'], 'high')
                entry.setdefault('warnings', []).append(warning)
    return entries


def print_results(entries):
    risk_colors = {'low': Fore.GREEN, 'medium': Fore.YELLOW, 'high': Fore.RED, 'critical': f'{Fore.RED}{Style.BRIGHT}', 'unknown': Fore.WHITE}

    print(f"\n{'=' * 65}")
    print(f"{Style.BRIGHT}{Fore.CYAN}  cron job audit{Style.RESET_ALL}")
    print(f"{'=' * 65}")
    print(f"\nfound {len(entries)} scheduled tasks\n")

    sources = {}
    for e in entries:
        sources.setdefault(e['source'], []).append(e)

    for source, jobs in sources.items():
        print(f"{Style.BRIGHT}{source}:{Style.RESET_ALL}")
        for job in jobs:
            color = risk_colors.get(job['risk'], '')
            print(f"  {color}[{job['risk'].upper():<8}]{Style.RESET_ALL} {job['entry'][:100]}")
            for w in job.get('warnings', []):
                print(f"  {Fore.RED}             ^ {w}{Style.RESET_ALL}")
        print()

    risk_counts = {}
    for e in entries:
        risk_counts[e['risk']] = risk_counts.get(e['risk'], 0) + 1
    print(f"{Style.BRIGHT}risk summary:{Style.RESET_ALL}")
    for r in ['critical', 'high', 'medium', 'low']:
        if r in risk_counts:
            print(f"  {risk_colors.get(r, '')}{r:<12}{Style.RESET_ALL} {risk_counts[r]}")
    print()


def main():
    parser = argparse.ArgumentParser(description="find and audit all scheduled tasks on the system")
    parser.add_argument('--json', help='save results to JSON')
    parser.add_argument('-q', '--quiet', action='store_true', help='only show medium+ risk')
    args = parser.parse_args()

    all_entries = []
    print("collecting cron jobs...")
    all_entries.extend(get_user_crontabs())
    all_entries.extend(get_system_crontabs())
    print("checking systemd timers...")
    all_entries.extend(get_systemd_timers())
    print("checking at queue...")
    all_entries.extend(get_at_jobs())
    print("analyzing risks...")
    all_entries = analyze_risks(all_entries)

    if args.quiet:
        all_entries = [e for e in all_entries if e['risk'] in ('medium', 'high', 'critical')]

    print_results(all_entries)

    if args.json:
        import json
        with open(args.json, 'w') as f:
            json.dump(all_entries, f, indent=2)
        print(f"{Fore.GREEN}saved to {args.json}{Style.RESET_ALL}")


if __name__ == '__main__':
    main()
