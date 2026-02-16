#!/usr/bin/env python3
"""
network_connections.py - Network connection analyzer

Analyzes active network connections and identifies suspicious patterns.

Author: ByteCreeper
"""

import argparse
import subprocess
import sys
import json
import platform
import socket

# Known malicious ports
SUSPICIOUS_PORTS = [
    4444, 5555, 6666, 31337, 12345, 1234, 4445, 5554, 6667,
    8888, 9999, 1337, 666, 1024, 65535, 31338, 8080
]

# Common C2 ports
C2_PORTS = [443, 8443, 80, 8080, 53, 445, 139, 22]

def run_cmd(cmd, shell=True):
    try:
        result = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=30)
        return result.stdout
    except:
        return ""

def get_connections_windows():
    """Get network connections on Windows"""
    connections = []
    
    output = run_cmd('netstat -ano')
    
    for line in output.split('\n'):
        parts = line.split()
        if len(parts) >= 5 and parts[0] in ['TCP', 'UDP']:
            local = parts[1]
            remote = parts[2] if parts[0] == 'TCP' else '*:*'
            state = parts[3] if parts[0] == 'TCP' and len(parts) > 3 else ''
            pid = parts[-1]
            
            local_parts = local.rsplit(':', 1)
            remote_parts = remote.rsplit(':', 1) if ':' in remote else [remote, '']
            
            connections.append({
                'proto': parts[0],
                'local_ip': local_parts[0] if local_parts else '',
                'local_port': int(local_parts[1]) if len(local_parts) > 1 and local_parts[1].isdigit() else 0,
                'remote_ip': remote_parts[0] if remote_parts else '',
                'remote_port': int(remote_parts[1]) if len(remote_parts) > 1 and remote_parts[1].isdigit() else 0,
                'state': state,
                'pid': pid
            })
    
    # Get process names
    proc_map = {}
    proc_output = run_cmd('tasklist /FO CSV /NH')
    for line in proc_output.split('\n'):
        parts = line.strip('"').split('","')
        if len(parts) >= 2:
            proc_map[parts[1]] = parts[0]
    
    for conn in connections:
        conn['process'] = proc_map.get(conn['pid'], 'Unknown')
    
    return connections

def get_connections_linux():
    """Get network connections on Linux"""
    connections = []
    
    output = run_cmd('ss -tupan 2>/dev/null || netstat -tupan 2>/dev/null')
    
    for line in output.split('\n')[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        
        proto = parts[0].upper()
        if proto not in ['TCP', 'UDP']:
            continue
        
        state = parts[1] if 'ESTAB' in line or 'LISTEN' in line or 'TIME' in line else ''
        local = parts[4] if len(parts) > 4 else ''
        remote = parts[5] if len(parts) > 5 else ''
        
        local_parts = local.rsplit(':', 1)
        remote_parts = remote.rsplit(':', 1)
        
        # Extract PID/process
        pid = ''
        process = ''
        for p in parts:
            if 'pid=' in p:
                pid = p.split('pid=')[1].split(',')[0]
            if '((' in p or '("' in p:
                process = p.strip('()').split(',')[0].strip('"')
        
        connections.append({
            'proto': proto,
            'local_ip': local_parts[0] if local_parts else '',
            'local_port': int(local_parts[1]) if len(local_parts) > 1 and local_parts[1].isdigit() else 0,
            'remote_ip': remote_parts[0] if remote_parts else '',
            'remote_port': int(remote_parts[1]) if len(remote_parts) > 1 and remote_parts[1].isdigit() else 0,
            'state': state,
            'pid': pid,
            'process': process
        })
    
    return connections

def resolve_ip(ip):
    """Reverse DNS lookup"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return None

def analyze_connection(conn):
    """Analyze a connection for suspicious indicators"""
    findings = []
    
    remote_port = conn.get('remote_port', 0)
    local_port = conn.get('local_port', 0)
    remote_ip = conn.get('remote_ip', '')
    state = conn.get('state', '')
    
    # Check suspicious ports
    if remote_port in SUSPICIOUS_PORTS:
        findings.append(f"Suspicious remote port: {remote_port}")
    
    if local_port in SUSPICIOUS_PORTS:
        findings.append(f"Suspicious local port: {local_port}")
    
    # High ports with established connections
    if state == 'ESTABLISHED' and remote_port > 49000:
        findings.append(f"Established connection to high port: {remote_port}")
    
    # Internal IP connecting to external on suspicious ports
    if remote_ip and not remote_ip.startswith(('10.', '192.168.', '172.16.', '127.')):
        if remote_port in [4444, 5555, 6666]:
            findings.append(f"External connection on common RAT port")
    
    return findings

def main():
    parser = argparse.ArgumentParser(description="Network connection analyzer")
    parser.add_argument("--established", action="store_true", help="Show only ESTABLISHED connections")
    parser.add_argument("--external", action="store_true", help="Show only external connections")
    parser.add_argument("--suspicious", action="store_true", help="Show only suspicious connections")
    parser.add_argument("--resolve", action="store_true", help="Resolve IP addresses")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    is_windows = platform.system().lower() == 'windows'
    
    print("[*] Getting network connections...", file=sys.stderr)
    
    connections = get_connections_windows() if is_windows else get_connections_linux()
    
    # Analyze and filter
    results = []
    for conn in connections:
        conn['suspicious'] = analyze_connection(conn)
        
        if args.established and conn.get('state') != 'ESTABLISHED':
            continue
        
        if args.external:
            remote = conn.get('remote_ip', '')
            if remote.startswith(('10.', '192.168.', '172.16.', '127.', '0.0.0.0', '*', '[')):
                continue
        
        if args.suspicious and not conn['suspicious']:
            continue
        
        if args.resolve and conn.get('remote_ip'):
            conn['remote_hostname'] = resolve_ip(conn['remote_ip'])
        
        results.append(conn)
    
    suspicious_count = sum(1 for c in results if c.get('suspicious'))
    
    if args.json:
        output = json.dumps(results, indent=2)
        if args.output:
            with open(args.output, 'w') as f:
                f.write(output)
        else:
            print(output)
    else:
        print(f"\n{'='*70}")
        print(f"Network Connections ({len(results)} total, {suspicious_count} suspicious)")
        print('='*70)
        
        # Suspicious first
        if suspicious_count:
            print(f"\n[Suspicious Connections]")
            for conn in results:
                if conn.get('suspicious'):
                    print(f"  {conn['proto']} {conn['local_ip']}:{conn['local_port']} -> {conn['remote_ip']}:{conn['remote_port']} [{conn['state']}]")
                    print(f"      Process: {conn.get('process', 'Unknown')} (PID: {conn.get('pid', 'N/A')})")
                    for f in conn['suspicious']:
                        print(f"      -> {f}")
        
        print(f"\n[All Connections]")
        print(f"{'PROTO':<6} {'LOCAL':<25} {'REMOTE':<25} {'STATE':<12} {'PROCESS'}")
        print('-'*90)
        for conn in results[:50]:
            local = f"{conn['local_ip']}:{conn['local_port']}"[:24]
            remote = f"{conn['remote_ip']}:{conn['remote_port']}"[:24]
            print(f"{conn['proto']:<6} {local:<25} {remote:<25} {conn['state']:<12} {conn.get('process', '')[:15]}")

if __name__ == "__main__":
    main()
