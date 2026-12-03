#!/bin/sh
# Run the two pairs of simulators against each other on loopback (127.0.0.1-4, UDP port 8805):
#   smf_sim (N4)  <-> upf_sim  and  sgwc_sim (Sxa) <-> sgwu_sim.
# Exit status 0 if both control plane simulators ran their session through. Used by CI.
set -eu
cargo build -q -p onwai-pfcp-udp --examples
bin=target/debug/examples
$bin/upf_sim >/dev/null &
upf=$!
$bin/sgwu_sim >/dev/null &
sgwu=$!
trap 'kill $upf $sgwu 2>/dev/null || true' EXIT
$bin/smf_sim
$bin/sgwc_sim
