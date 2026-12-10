"""Lab side: the real detonation infrastructure (runs only on a Linux VM with /etc/pyre-lab).

Separate from the core; its only point of contact with the OS is `shell.Shell`. The parsers
(`tetragon`, `gateway`) are pure and tested without Docker.
"""
