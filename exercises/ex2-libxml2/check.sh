#!/usr/bin/env bash
# Usage: ./check.sh part1 | part2   (see ../check_common.sh)
here="$(cd "$(dirname "$0")" && pwd)"
exec "$here/../check_common.sh" "$here" "$@"
