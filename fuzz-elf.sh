#!/usr/bin/env bash
# Kept for muscle memory: fuzz.sh now runs every target (see ./fuzz.sh --help).
exec "$(dirname "$0")/fuzz.sh" -t 1h elf "$@"
