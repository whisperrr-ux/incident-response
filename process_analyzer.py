#!/usr/bin/env python3
"""
process_analyzer.py - Process analysis and suspicious process detection

Analyzes running processes for suspicious indicators.

Author: ByteCreeper
"""

import argparse
import subprocess
import sys
import json
import platform
import os
import re

# Suspicious indicators
SUSPICIOUS_NAMES = [
    'mimikatz', 'procdump', 'psexec', 'cobaltstrike', 'beacon',
    'metasploit', 'meterpreter', 'empire', 'bloodhound', 'rubeus',
    'lazagne', 'pwdump', 'wce', 'gsecdump', 'netcat', 'nc.exe'
]

SUSPICIOUS_PATHS = [
    r'\temp\\', r'\tmp\\', r'\appdata\\local\\temp',
    r'\public\\', r'\\users\\public', r'\recycler',
    r'\programdata\\', r'c:\\windows\\temp'
]

LOL_BINS = [
    'certutil', 'bitsadmin', 'mshta', 'regsvr32', 'rundll32',
    'wscript', 'cscript', 'msbuild', 'installutil', 'regasm',
    'regsvcs', 'msconfig', 'msiexec', 'cmstp', 'xwizard'
]

def run_cmd(cmd, shell=True):
    try:
        result = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=60)
        return result.stdout
    except:
        return ""

def get_processes_windows():
    """Get detailed process info on Windows"""
    processes = []
    
    # Using WMIC for detailed info
    output = run_cmd('wmic process get ProcessId,Name,ExecutablePath,CommandLine,ParentProcessId /format:csv')
    
    for line in output.split('\n')[2:]:
        parts = line.strip().split(',')
        if len(parts) >= 5:
            processes.append({
                'pid': parts[4] if len(parts) > 4 else '',
                'name': parts[2] if len(parts) > 2 else '',
                'path': parts[1] if len(parts) > 1 else '',
                'cmdline': parts[0] if parts[0] else '',
                'ppid': parts[3] if len(parts) > 3 else ''
            })
    
    return processes

def get_processes_linux():
    """Get detailed process info on Linux"""
    processes = []
    
    output = run_cmd('ps -eo pid,ppid,user,comm,args --no-headers')
    
    for line in output.split('\n'):
        parts = line.split(None, 4)
        if len(parts) >= 4:
            processes.append({
                'pid': parts[0],
                'ppid': parts[1],
                'user': parts[2],
                'name': parts[3],
                'cmdline': parts[4] if len(parts) > 4 else ''
            })
    
    return processes

def analyze_process(proc):
    """Analyze a single process for suspicious indicators"""
    findings = []
    
    name = (proc.get('name') or '').lower()
    path = (proc.get('path') or '').lower()
    cmdline = (proc.get('cmdline') or '').lower()
    
    # Check suspicious names
    for sus in SUSPICIOUS_NAMES:
        if sus in name:
            findings.append(f"Suspicious name: {sus}")
    
    # Check suspicious paths
    for sus_path in SUSPICIOUS_PATHS:
        if sus_path in path:
            findings.append(f"Running from suspicious path: {sus_path}")
    
    # Check LOLBins with network activity patterns
    for lolbin in LOL_BINS:
        if lolbin in name:
            if any(x in cmdline for x in ['http', 'ftp', '//', 'download']):
                findings.append(f"LOLBin with network activity: {lolbin}")
            elif 'encode' in cmdline or 'decode' in cmdline:
                findings.append(f"LOLBin with encoding: {lolbin}")
    
    # PowerShell suspicious patterns
    if 'powershell' in name:
        sus_patterns = [
            '-enc', '-encodedcommand', '-nop', '-noprofile',
            '-exec bypass', '-w hidden', 'downloadstring',
            'invoke-expression', 'iex', 'invoke-webrequest'
        ]
        for pattern in sus_patterns:
            if pattern in cmdline:
                findings.append(f"Suspicious PowerShell: {pattern}")
                break
    
    # Process masquerading (wrong path)
    system_procs = {
        'svchost.exe': r'c:\windows\system32',
        'lsass.exe': r'c:\windows\system32',
        'services.exe': r'c:\windows\system32',
        'csrss.exe': r'c:\windows\system32',
    }
    
    for sys_proc, expected_path in system_procs.items():
        if sys_proc in name and path and expected_path not in path:
            findings.append(f"Possible masquerading: {name} not in expected location")
    
    return findings

def main():
    parser = argparse.ArgumentParser(description="Process analyzer")
    parser.add_argument("-p", "--pid", help="Analyze specific PID")
    parser.add_argument("--suspicious-only", action="store_true", help="Show only suspicious processes")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    is_windows = platform.system().lower() == 'windows'
    
    print("[*] Analyzing processes...", file=sys.stderr)
    
    processes = get_processes_windows() if is_windows else get_processes_linux()
    
    results = []
    for proc in processes:
        findings = analyze_process(proc)
        proc['suspicious'] = findings
        
        if args.suspicious_only and not findings:
            continue
        
        if args.pid and str(proc.get('pid')) != args.pid:
            continue
        
        results.append(proc)
    
    suspicious_count = sum(1 for p in results if p.get('suspicious'))
    
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print(f"\n{'='*60}")
        print(f"Process Analysis ({len(results)} processes, {suspicious_count} suspicious)")
        print('='*60)
        
        for proc in results:
            if proc.get('suspicious'):
                print(f"\n[!] PID {proc['pid']}: {proc['name']}")
                print(f"    Path: {proc.get('path', 'N/A')[:60]}")
                print(f"    CmdLine: {proc.get('cmdline', 'N/A')[:80]}")
                for finding in proc['suspicious']:
                    print(f"    -> {finding}")
        
        if not args.suspicious_only:
            print(f"\n[Normal Processes]")
            for proc in results[:30]:
                if not proc.get('suspicious'):
                    print(f"  PID {proc['pid']}: {proc['name']}")

if __name__ == "__main__":
    main()
