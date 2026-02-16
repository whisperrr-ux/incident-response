# Incident Response Tools

Scripts for system triage, artifact collection, and incident analysis.

## Scripts

| Script | Description |
|--------|-------------|
| `system_triage.py` | Quick system state collection (processes, connections, users, services) |
| `persistence_check.py` | Check common persistence mechanisms (registry, startup, cron, services) |
| `process_analyzer.py` | Analyze running processes for suspicious indicators |
| `network_connections.py` | Network connection analyzer with suspicious pattern detection |
| `artifact_collector.py` | Collect forensic artifacts for offline analysis |
| `memory_strings.py` | Extract and analyze strings from memory dumps |

## Installation

No external dependencies required. All scripts use Python standard library.

## Usage

### System Triage
```bash
python system_triage.py
python system_triage.py --json -o triage.json
```

### Persistence Check
```bash
python persistence_check.py
python persistence_check.py --json
```

### Process Analyzer
```bash
python process_analyzer.py
python process_analyzer.py --suspicious-only
python process_analyzer.py -p 1234
```

### Network Connections
```bash
python network_connections.py
python network_connections.py --established --external
python network_connections.py --suspicious --resolve
```

### Artifact Collector
```bash
python artifact_collector.py -o ./evidence
python artifact_collector.py --zip
```

### Memory Strings
```bash
python memory_strings.py memdump.raw
python memory_strings.py memdump.raw --json -o strings.json
python memory_strings.py memdump.raw --raw > all_strings.txt
```

## Platform Support

All scripts work on both Windows and Linux, automatically detecting the OS and using appropriate commands.

## Notes

- Some scripts may require elevated privileges for full functionality
- Artifact collector creates a timestamped output directory
- Network analysis includes common C2/RAT port detection
