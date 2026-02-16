#!/usr/bin/env python3
"""
memory_strings.py - Extract strings from memory dumps

Extracts and analyzes strings from memory dump files.

Author: ByteCreeper
"""

import argparse
import sys
import json
import re
import mmap
from collections import defaultdict

# IOC patterns
PATTERNS = {
    'ipv4': re.compile(rb'(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'),
    'url': re.compile(rb'https?://[^\s<>"\'}\])]+'),
    'email': re.compile(rb'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
    'domain': re.compile(rb'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|info|biz)'),
    'filepath_win': re.compile(rb'[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)+[^\\/:*?"<>|\r\n]*'),
    'filepath_unix': re.compile(rb'/(?:[^/\x00]+/)+[^/\x00]+'),
    'registry': re.compile(rb'HKEY_[A-Z_]+\\[^\x00\r\n]+', re.IGNORECASE),
}

SUSPICIOUS_STRINGS = [
    b'mimikatz', b'sekurlsa', b'lsadump', b'kerberos',
    b'cmd.exe', b'powershell', b'/bin/sh', b'/bin/bash',
    b'CreateRemoteThread', b'VirtualAllocEx', b'WriteProcessMemory',
    b'password', b'passwd', b'credential', b'token',
    b'bitcoin', b'wallet', b'ransom', b'encrypt',
]

def extract_strings(data, min_length=4):
    """Extract ASCII and Unicode strings"""
    strings = []
    
    # ASCII strings
    ascii_pattern = re.compile(rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}')
    for match in ascii_pattern.finditer(data):
        strings.append(('ascii', match.group().decode('ascii', errors='ignore')))
    
    # Unicode strings (UTF-16 LE)
    unicode_pattern = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_length).encode() + rb',}')
    for match in unicode_pattern.finditer(data):
        try:
            decoded = match.group().decode('utf-16-le', errors='ignore')
            if len(decoded) >= min_length:
                strings.append(('unicode', decoded))
        except:
            pass
    
    return strings

def analyze_strings(strings):
    """Analyze strings for IOCs and suspicious content"""
    results = {
        'total': len(strings),
        'iocs': defaultdict(list),
        'suspicious': [],
        'interesting': []
    }
    
    seen = set()
    
    for encoding, s in strings:
        s_bytes = s.encode('utf-8', errors='ignore')
        s_lower = s.lower()
        
        # Check IOC patterns
        for ioc_type, pattern in PATTERNS.items():
            for match in pattern.finditer(s_bytes):
                value = match.group().decode('utf-8', errors='ignore')
                if value not in seen:
                    results['iocs'][ioc_type].append(value)
                    seen.add(value)
        
        # Check suspicious strings
        for sus in SUSPICIOUS_STRINGS:
            if sus in s_bytes.lower():
                if s not in [x['string'] for x in results['suspicious']]:
                    results['suspicious'].append({
                        'string': s[:200],
                        'match': sus.decode()
                    })
                break
        
        # Interesting strings (commands, paths)
        if any(x in s_lower for x in ['exec', 'shell', 'admin', 'root', 'system32']):
            if len(s) > 10 and s not in [x['string'] for x in results['interesting']]:
                results['interesting'].append({
                    'encoding': encoding,
                    'string': s[:200]
                })
    
    # Convert defaultdict
    results['iocs'] = {k: list(set(v))[:50] for k, v in results['iocs'].items()}
    results['suspicious'] = results['suspicious'][:100]
    results['interesting'] = results['interesting'][:100]
    
    return results

def process_file(filepath, min_length=4, chunk_size=10*1024*1024):
    """Process a memory dump file"""
    all_strings = []
    
    try:
        with open(filepath, 'rb') as f:
            # Try memory mapping for large files
            try:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    for i in range(0, len(mm), chunk_size):
                        chunk = mm[i:i+chunk_size]
                        all_strings.extend(extract_strings(chunk, min_length))
                        print(f"  Processed {(i+chunk_size)//1024//1024}MB...", file=sys.stderr)
            except:
                # Fallback to regular reading
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    all_strings.extend(extract_strings(chunk, min_length))
                    
    except Exception as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        return None
    
    return all_strings

def main():
    parser = argparse.ArgumentParser(description="Extract strings from memory dumps")
    parser.add_argument("file", help="Memory dump file")
    parser.add_argument("-m", "--min-length", type=int, default=4, help="Minimum string length (default: 4)")
    parser.add_argument("--raw", action="store_true", help="Output raw strings only")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("-o", "--output", help="Output file")
    
    args = parser.parse_args()
    
    print(f"[*] Processing: {args.file}", file=sys.stderr)
    
    strings = process_file(args.file, args.min_length)
    
    if strings is None:
        sys.exit(1)
    
    print(f"[*] Extracted {len(strings)} strings", file=sys.stderr)
    
    if args.raw:
        output = '\n'.join(s for _, s in strings)
        if args.output:
            with open(args.output, 'w', errors='ignore') as f:
                f.write(output)
        else:
            print(output)
    else:
        print("[*] Analyzing strings...", file=sys.stderr)
        results = analyze_strings(strings)
        
        if args.json:
            output = json.dumps(results, indent=2)
            if args.output:
                with open(args.output, 'w') as f:
                    f.write(output)
            else:
                print(output)
        else:
            print(f"\n{'='*60}")
            print(f"Memory Strings Analysis")
            print(f"Total strings: {results['total']}")
            print('='*60)
            
            for ioc_type, iocs in results['iocs'].items():
                if iocs:
                    print(f"\n[{ioc_type.upper()}] ({len(iocs)})")
                    for ioc in iocs[:15]:
                        print(f"  {ioc}")
            
            if results['suspicious']:
                print(f"\n[Suspicious Strings] ({len(results['suspicious'])})")
                for s in results['suspicious'][:20]:
                    print(f"  [{s['match']}] {s['string'][:80]}")

if __name__ == "__main__":
    main()
