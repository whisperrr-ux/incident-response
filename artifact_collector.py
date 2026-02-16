#!/usr/bin/env python3
"""
artifact_collector.py - Forensic artifact collector

Collects common IR artifacts for offline analysis.

Author: ByteCreeper
"""

import argparse
import subprocess
import sys
import json
import platform
import os
import shutil
import zipfile
from datetime import datetime
from pathlib import Path

def run_cmd(cmd, shell=True):
    try:
        result = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=120)
        return result.stdout
    except Exception as e:
        return f"Error: {e}"

def collect_windows_artifacts(output_dir):
    """Collect Windows artifacts"""
    artifacts = []
    
    # System info
    print("[*] Collecting system info...", file=sys.stderr)
    with open(output_dir / 'systeminfo.txt', 'w') as f:
        f.write(run_cmd('systeminfo'))
    artifacts.append('systeminfo.txt')
    
    # Running processes
    print("[*] Collecting processes...", file=sys.stderr)
    with open(output_dir / 'processes.txt', 'w') as f:
        f.write(run_cmd('tasklist /V'))
        f.write('\n\n--- WMIC ---\n')
        f.write(run_cmd('wmic process list full'))
    artifacts.append('processes.txt')
    
    # Network connections
    print("[*] Collecting network connections...", file=sys.stderr)
    with open(output_dir / 'netstat.txt', 'w') as f:
        f.write(run_cmd('netstat -anob'))
    artifacts.append('netstat.txt')
    
    # Services
    print("[*] Collecting services...", file=sys.stderr)
    with open(output_dir / 'services.txt', 'w') as f:
        f.write(run_cmd('sc query'))
        f.write('\n\n--- Auto-Start Services ---\n')
        f.write(run_cmd('wmic service where startmode="auto" get name,pathname'))
    artifacts.append('services.txt')
    
    # Scheduled tasks
    print("[*] Collecting scheduled tasks...", file=sys.stderr)
    with open(output_dir / 'scheduled_tasks.txt', 'w') as f:
        f.write(run_cmd('schtasks /query /fo list /v'))
    artifacts.append('scheduled_tasks.txt')
    
    # Users and groups
    print("[*] Collecting users...", file=sys.stderr)
    with open(output_dir / 'users.txt', 'w') as f:
        f.write(run_cmd('net user'))
        f.write('\n\n--- Local Groups ---\n')
        f.write(run_cmd('net localgroup'))
        f.write('\n\n--- Administrators ---\n')
        f.write(run_cmd('net localgroup administrators'))
    artifacts.append('users.txt')
    
    # Registry autoruns
    print("[*] Collecting registry autoruns...", file=sys.stderr)
    with open(output_dir / 'autoruns.txt', 'w') as f:
        reg_keys = [
            r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
        ]
        for key in reg_keys:
            f.write(f'\n=== {key} ===\n')
            f.write(run_cmd(f'reg query "{key}" 2>nul'))
    artifacts.append('autoruns.txt')
    
    # DNS cache
    print("[*] Collecting DNS cache...", file=sys.stderr)
    with open(output_dir / 'dns_cache.txt', 'w') as f:
        f.write(run_cmd('ipconfig /displaydns'))
    artifacts.append('dns_cache.txt')
    
    # ARP cache
    print("[*] Collecting ARP cache...", file=sys.stderr)
    with open(output_dir / 'arp_cache.txt', 'w') as f:
        f.write(run_cmd('arp -a'))
    artifacts.append('arp_cache.txt')
    
    # Recent files (if accessible)
    print("[*] Collecting recent files list...", file=sys.stderr)
    recent_path = os.path.expandvars(r'%APPDATA%\Microsoft\Windows\Recent')
    if os.path.exists(recent_path):
        with open(output_dir / 'recent_files.txt', 'w') as f:
            for item in os.listdir(recent_path):
                f.write(f"{item}\n")
        artifacts.append('recent_files.txt')
    
    # Prefetch list
    print("[*] Collecting prefetch list...", file=sys.stderr)
    prefetch_path = r'C:\Windows\Prefetch'
    if os.path.exists(prefetch_path):
        with open(output_dir / 'prefetch_list.txt', 'w') as f:
            for item in sorted(os.listdir(prefetch_path)):
                stat = os.stat(os.path.join(prefetch_path, item))
                f.write(f"{item} | {datetime.fromtimestamp(stat.st_mtime)}\n")
        artifacts.append('prefetch_list.txt')
    
    return artifacts

def collect_linux_artifacts(output_dir):
    """Collect Linux artifacts"""
    artifacts = []
    
    # System info
    print("[*] Collecting system info...", file=sys.stderr)
    with open(output_dir / 'systeminfo.txt', 'w') as f:
        f.write("=== uname ===\n")
        f.write(run_cmd('uname -a'))
        f.write("\n\n=== /etc/os-release ===\n")
        f.write(run_cmd('cat /etc/os-release 2>/dev/null'))
        f.write("\n\n=== uptime ===\n")
        f.write(run_cmd('uptime'))
    artifacts.append('systeminfo.txt')
    
    # Processes
    print("[*] Collecting processes...", file=sys.stderr)
    with open(output_dir / 'processes.txt', 'w') as f:
        f.write(run_cmd('ps auxwww'))
    artifacts.append('processes.txt')
    
    # Network
    print("[*] Collecting network info...", file=sys.stderr)
    with open(output_dir / 'network.txt', 'w') as f:
        f.write("=== ss -tupan ===\n")
        f.write(run_cmd('ss -tupan 2>/dev/null || netstat -tupan'))
        f.write("\n\n=== ip addr ===\n")
        f.write(run_cmd('ip addr 2>/dev/null || ifconfig'))
        f.write("\n\n=== ip route ===\n")
        f.write(run_cmd('ip route 2>/dev/null || route -n'))
    artifacts.append('network.txt')
    
    # Users
    print("[*] Collecting user info...", file=sys.stderr)
    with open(output_dir / 'users.txt', 'w') as f:
        f.write("=== who ===\n")
        f.write(run_cmd('who'))
        f.write("\n\n=== last ===\n")
        f.write(run_cmd('last -n 50'))
        f.write("\n\n=== /etc/passwd ===\n")
        f.write(run_cmd('cat /etc/passwd'))
    artifacts.append('users.txt')
    
    # Cron
    print("[*] Collecting cron jobs...", file=sys.stderr)
    with open(output_dir / 'cron.txt', 'w') as f:
        f.write("=== /etc/crontab ===\n")
        f.write(run_cmd('cat /etc/crontab 2>/dev/null'))
        f.write("\n\n=== crontab -l ===\n")
        f.write(run_cmd('crontab -l 2>/dev/null'))
        f.write("\n\n=== /etc/cron.d ===\n")
        f.write(run_cmd('ls -la /etc/cron.d 2>/dev/null'))
    artifacts.append('cron.txt')
    
    # Services
    print("[*] Collecting services...", file=sys.stderr)
    with open(output_dir / 'services.txt', 'w') as f:
        f.write(run_cmd('systemctl list-units --type=service 2>/dev/null || service --status-all 2>/dev/null'))
    artifacts.append('services.txt')
    
    # Auth log
    print("[*] Collecting auth logs...", file=sys.stderr)
    with open(output_dir / 'auth_log.txt', 'w') as f:
        f.write(run_cmd('tail -500 /var/log/auth.log 2>/dev/null || tail -500 /var/log/secure 2>/dev/null'))
    artifacts.append('auth_log.txt')
    
    return artifacts

def main():
    parser = argparse.ArgumentParser(description="Forensic artifact collector")
    parser.add_argument("-o", "--output", default="artifacts", help="Output directory")
    parser.add_argument("--zip", action="store_true", help="Create ZIP archive")
    
    args = parser.parse_args()
    
    is_windows = platform.system().lower() == 'windows'
    
    # Create output directory
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    hostname = platform.node()
    output_dir = Path(args.output) / f"{hostname}_{timestamp}"
    output_dir.mkdir(parents=True, exist_ok=True)
    
    print(f"[*] Collecting artifacts to: {output_dir}", file=sys.stderr)
    
    artifacts = collect_windows_artifacts(output_dir) if is_windows else collect_linux_artifacts(output_dir)
    
    # Create manifest
    manifest = {
        'hostname': hostname,
        'timestamp': timestamp,
        'os': platform.system(),
        'artifacts': artifacts
    }
    
    with open(output_dir / 'manifest.json', 'w') as f:
        json.dump(manifest, f, indent=2)
    
    print(f"\n[+] Collected {len(artifacts)} artifacts", file=sys.stderr)
    
    # Create ZIP if requested
    if args.zip:
        zip_path = f"{output_dir}.zip"
        print(f"[*] Creating ZIP: {zip_path}", file=sys.stderr)
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            for item in output_dir.iterdir():
                zf.write(item, item.name)
        print(f"[+] ZIP created: {zip_path}", file=sys.stderr)
    
    print(f"\n[+] Collection complete: {output_dir}", file=sys.stderr)

if __name__ == "__main__":
    main()
