# loghound

Quick SSH login analyzer for Linux auth logs.

Parses an auth log (file or `journalctl _COMM=sshd` dump), counts
successful and failed SSH logins, and lists the top source IPs behind
failed attempts — useful for spotting brute-force activity at a glance.

## Usage
