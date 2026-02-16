#!/usr/bin/env python3
"""
persistence_check.py - Check common persistence mechanisms

Identifies potential persistence mechanisms on Windows and Linux.

Author: ByteCreeper
"""

import argparse
import subprocess
import sys
import json
import platform
import os
from pathlib import Path

def run_cmd(cmd, shell=True):
    try:
        result = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=30)
        return result.stdout.strip()
    except:
        return ""

def check_windows_persistence():
    """Check Windows persistence locations"""
    findings = []
    
    # Registry Run keys
    run_keys = [
        r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    ]
    
    for key in run_keys:
        output = run_cmd(f'reg query "{key}" 2>nul')
        if output and 'ERROR' not in output:
            for line in output.split('\n'):
                if 'REG_SZ' in line or 'REG_EXPAND_SZ' in line:
                    findings.append({
                        'type': 'Registry Run Key',
                        'location': key,
                        'value': line.strip()[:200]
                    })
    
    # Startup folders
    startup_paths = [
        os.path.expandvars(r'%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup'),
        os.path.expandvars(r'%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup'),
    ]
    
    for path in startup_paths:
        if os.path.exists(path):
            for f in os.listdir(path):
                findings.append({
                    'type': 'Startup Folder',
                    'location': path,
                    'file': f
                })
    
    # Scheduled Tasks
    output = run_cmd('schtasks /query /fo csv /v 2>nul')
    task_count = 0
    for line in output.split('\n')[1:]:
        if line.strip() and task_count < 50:
            parts = line.split('","')
            if len(parts) >= 8 and parts[2] != 'Disabled':
                findings.append({
                    'type': 'Scheduled Task',
                    'name': parts[0].strip('"'),
                    'action': parts[7][:100] if len(parts) > 7 else ''
                })
                task_count += 1
    
    # Services
    output = run_cmd('wmic service where "startmode=\'auto\'" get name,pathname /format:csv 2>nul')
    for line in output.split('\n')[2:]:
        parts = line.split(',')
        if len(parts) >= 3:
            findings.append({
                'type': 'Auto-Start Service',
                'name': parts[1],
                'path': parts[2][:100]
            })
    
    # WMI Subscriptions
    output = run_cmd('wmic /namespace:\\\\root\\subscription PATH __EventConsumer get Name /format:csv 2>nul')
    for line in output.split('\n')[2:]:
        if line.strip():
            findings.append({
                'type': 'WMI Event Consumer',
                'name': line.strip()
            })
    
    return findings

def check_linux_persistence():
    """Check Linux persistence locations"""
    findings = []
    
    # Cron jobs
    cron_paths = [
        '/etc/crontab',
        '/etc/cron.d',
        '/var/spool/cron/crontabs',
    ]
    
    for path in cron_paths:
        if os.path.exists(path):
            if os.path.isfile(path):
                with open(path, 'r', errors='ignore') as f:
                    for line in f:
                        if line.strip() and not line.startswith('#'):
                            findings.append({
                                'type': 'Cron Job',
                                'location': path,
                                'job': line.strip()[:100]
                            })
            elif os.path.isdir(path):
                for f in os.listdir(path):
                    findings.append({
                        'type': 'Cron Directory',
                        'location': path,
                        'file': f
                    })
    
    # Systemd services
    systemd_paths = [
        '/etc/systemd/system',
        '/usr/lib/systemd/system',
        str(Path.home() / '.config/systemd/user'),
    ]
    
    for path in systemd_paths:
        if os.path.exists(path):
            for f in os.listdir(path):
                if f.endswith('.service'):
                    findings.append({
                        'type': 'Systemd Service',
                        'location': path,
                        'file': f
                    })
    
    # Init scripts
    init_paths = ['/etc/init.d', '/etc/rc.local']
    for path in init_paths:
        if os.path.exists(path):
            if os.path.isdir(path):
                for f in os.listdir(path):
                    findings.append({
                        'type': 'Init Script',
                        'location': path,
                        'file': f
                    })
            elif os.path.isfile(path):
                findings.append({
                    'type': 'RC Local',
                    'location': path
                })
    
    # Shell profiles
    profile_files = [
        '/etc/profile',
        '/etc/bash.bashrc',
        str(Path.home() / '.bashrc'),
        str(Path.home() / '.bash_profile'),
        str(Path.home() / '.profile'),
    ]
    
    for path in profile_files:
        if os.path.exists(path):
            findings.append({
                'type': 'Shell Profile',
                'location': path
            })
    
    # SSH authorized keys
    ssh_path = Path.home() / '.ssh/authorized_keys'
    if ssh_path.exists():
        with open(ssh_path, 'r', errors='ignore') as f:
            keys = [l.strip() for l in f if l.strip() and not l.startswith('#')]
            findings.append({
                'type': 'SSH Authorized Keys',
                'location': str(ssh_path),
                'count': len(keys)
            })
    
    return findings

def main():
    parser = argparse.ArgumentParser(description="Check persistence mechanisms")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    is_windows = platform.system().lower() == 'windows'
    
    print(f"[*] Checking persistence mechanisms on {platform.system()}...", file=sys.stderr)
    
    findings = check_windows_persistence() if is_windows else check_linux_persistence()
    
    if args.json:
        output = json.dumps(findings, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print(f"\n{'='*60}")
        print(f"Persistence Check ({len(findings)} items)")
        print('='*60)
        
        by_type = {}
        for f in findings:
            t = f['type']
            if t not in by_type:
                by_type[t] = []
            by_type[t].append(f)
        
        for ptype, items in by_type.items():
            print(f"\n[{ptype}] ({len(items)})")
            for item in items[:10]:
                loc = item.get('location', item.get('name', ''))
                extra = item.get('file', item.get('value', item.get('job', '')))
                if extra:
                    print(f"  {loc}: {extra[:60]}")
                else:
                    print(f"  {loc}")

if __name__ == "__main__":
    main()
