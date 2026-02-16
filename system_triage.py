#!/usr/bin/env python3
"""
system_triage.py - Quick system triage for incident response

Collects system state: processes, connections, users, services.
Works on Windows and Linux.

Author: ByteCreeper
"""

import argparse
import subprocess
import sys
import json
import platform
import os
from datetime import datetime

def run_cmd(cmd, shell=True):
    """Run command and return output"""
    try:
        result = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=30)
        return result.stdout.strip()
    except Exception as e:
        return f"Error: {e}"

def get_system_info():
    """Get basic system information"""
    return {
        'hostname': platform.node(),
        'os': platform.system(),
        'os_version': platform.version(),
        'architecture': platform.machine(),
        'timestamp': datetime.now().isoformat()
    }

def get_processes_windows():
    """Get running processes on Windows"""
    output = run_cmd('tasklist /V /FO CSV')
    processes = []
    for line in output.split('\n')[1:]:
        if line.strip():
            parts = line.strip('"').split('","')
            if len(parts) >= 6:
                processes.append({
                    'name': parts[0],
                    'pid': parts[1],
                    'memory': parts[4],
                    'user': parts[6] if len(parts) > 6 else 'N/A'
                })
    return processes

def get_processes_linux():
    """Get running processes on Linux"""
    output = run_cmd('ps aux --no-headers')
    processes = []
    for line in output.split('\n'):
        parts = line.split(None, 10)
        if len(parts) >= 11:
            processes.append({
                'user': parts[0],
                'pid': parts[1],
                'cpu': parts[2],
                'mem': parts[3],
                'command': parts[10][:100]
            })
    return processes

def get_connections_windows():
    """Get network connections on Windows"""
    output = run_cmd('netstat -ano')
    connections = []
    for line in output.split('\n')[4:]:
        parts = line.split()
        if len(parts) >= 5:
            connections.append({
                'proto': parts[0],
                'local': parts[1],
                'remote': parts[2],
                'state': parts[3] if len(parts) > 3 else '',
                'pid': parts[-1]
            })
    return connections

def get_connections_linux():
    """Get network connections on Linux"""
    output = run_cmd('ss -tupan 2>/dev/null || netstat -tupan 2>/dev/null')
    connections = []
    for line in output.split('\n')[1:]:
        parts = line.split()
        if len(parts) >= 5:
            connections.append({
                'proto': parts[0],
                'local': parts[4] if len(parts) > 4 else '',
                'remote': parts[5] if len(parts) > 5 else '',
                'state': parts[1] if 'ESTAB' in line or 'LISTEN' in line else ''
            })
    return connections

def get_users_windows():
    """Get logged in users on Windows"""
    output = run_cmd('query user 2>nul')
    users = []
    for line in output.split('\n')[1:]:
        if line.strip():
            parts = line.split()
            if parts:
                users.append({'username': parts[0].strip('>')})
    return users

def get_users_linux():
    """Get logged in users on Linux"""
    output = run_cmd('who')
    users = []
    for line in output.split('\n'):
        parts = line.split()
        if parts:
            users.append({
                'username': parts[0],
                'terminal': parts[1] if len(parts) > 1 else '',
                'login_time': ' '.join(parts[2:4]) if len(parts) > 3 else ''
            })
    return users

def get_services_windows():
    """Get running services on Windows"""
    output = run_cmd('sc query state=running')
    services = []
    current = {}
    for line in output.split('\n'):
        if 'SERVICE_NAME:' in line:
            if current:
                services.append(current)
            current = {'name': line.split(':', 1)[1].strip()}
        elif 'DISPLAY_NAME:' in line:
            current['display_name'] = line.split(':', 1)[1].strip()
    if current:
        services.append(current)
    return services

def get_services_linux():
    """Get running services on Linux"""
    output = run_cmd('systemctl list-units --type=service --state=running --no-pager 2>/dev/null')
    services = []
    for line in output.split('\n')[1:]:
        parts = line.split()
        if parts and '.service' in parts[0]:
            services.append({'name': parts[0], 'state': 'running'})
    return services

def get_scheduled_tasks_windows():
    """Get scheduled tasks on Windows"""
    output = run_cmd('schtasks /query /fo csv /v')
    tasks = []
    for line in output.split('\n')[1:50]:  # Limit output
        parts = line.split('","')
        if len(parts) >= 3:
            tasks.append({
                'name': parts[0].strip('"'),
                'status': parts[2] if len(parts) > 2 else '',
                'next_run': parts[1] if len(parts) > 1 else ''
            })
    return tasks

def get_cron_linux():
    """Get cron jobs on Linux"""
    crons = []
    # System crontab
    output = run_cmd('cat /etc/crontab 2>/dev/null')
    for line in output.split('\n'):
        if line.strip() and not line.startswith('#'):
            crons.append({'source': '/etc/crontab', 'job': line[:100]})
    # User crontabs
    output = run_cmd('crontab -l 2>/dev/null')
    for line in output.split('\n'):
        if line.strip() and not line.startswith('#'):
            crons.append({'source': 'user', 'job': line[:100]})
    return crons

def triage_system():
    """Perform full system triage"""
    is_windows = platform.system().lower() == 'windows'
    
    triage = {
        'system': get_system_info(),
        'processes': get_processes_windows() if is_windows else get_processes_linux(),
        'connections': get_connections_windows() if is_windows else get_connections_linux(),
        'users': get_users_windows() if is_windows else get_users_linux(),
        'services': get_services_windows() if is_windows else get_services_linux(),
    }
    
    if is_windows:
        triage['scheduled_tasks'] = get_scheduled_tasks_windows()
    else:
        triage['cron_jobs'] = get_cron_linux()
    
    return triage

def print_triage(triage):
    print(f"\n{'='*60}")
    print(f"System Triage Report")
    print(f"Host: {triage['system']['hostname']}")
    print(f"Time: {triage['system']['timestamp']}")
    print('='*60)
    
    print(f"\n[System Info]")
    for k, v in triage['system'].items():
        print(f"  {k}: {v}")
    
    print(f"\n[Processes] ({len(triage['processes'])})")
    for p in triage['processes'][:20]:
        print(f"  PID {p.get('pid', 'N/A')}: {p.get('name', p.get('command', 'N/A'))[:50]}")
    
    print(f"\n[Network Connections] ({len(triage['connections'])})")
    for c in triage['connections'][:20]:
        print(f"  {c.get('proto', '')} {c.get('local', '')} -> {c.get('remote', '')} [{c.get('state', '')}]")
    
    print(f"\n[Logged In Users] ({len(triage['users'])})")
    for u in triage['users']:
        print(f"  {u.get('username', 'N/A')}")
    
    print(f"\n[Running Services] ({len(triage['services'])})")
    for s in triage['services'][:15]:
        print(f"  {s.get('name', 'N/A')}")

def main():
    parser = argparse.ArgumentParser(description="Quick system triage")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    print("[*] Performing system triage...", file=sys.stderr)
    triage = triage_system()
    
    if args.json:
        output = json.dumps(triage, indent=2, default=str)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
            print(f"[+] Saved to: {args.output}", file=sys.stderr)
        else:
            print(output)
    else:
        print_triage(triage)
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(triage, f, indent=2, default=str)
            print(f"\n[+] JSON saved to: {args.output}", file=sys.stderr)

if __name__ == "__main__":
    main()
