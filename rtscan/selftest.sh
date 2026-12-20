#!/usr/bin/env bash
# selftest.sh - host build + synthetic-image pipeline check for rtscan.cpp
# Run on any machine with g++. Exits nonzero on any failed assertion.
set -e
cd "$(dirname "$0")"
g++ -O2 -std=c++17 -DSELFTEST rtscan.cpp hde64.c -o rtscan_selftest
./rtscan_selftest
