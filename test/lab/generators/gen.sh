#!/bin/bash
# gen.sh <scenarios dir>: (re)write scenarios/generated/ from the generators
python3 "$(dirname "$0")/gen.py" "${1:-$(dirname "$0")/../scenarios}"
