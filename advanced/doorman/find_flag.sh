#!/bin/bash

host=cns-test.idlab.uantwerpen.be
for p in $(seq 50000 50100); do
  body=$(curl -s --max-time 2 "http://$host:$p/flag")
  if [ -n "$body" ] && ! printf '%s' "$body" | grep -qi "ctfd"; then
    echo "=== port $p ==="
    printf '%s\n' "$body" | head -c 200
    PORT=$p
    curl -s http://cns-test.idlab.uantwerpen.be:$PORT/knock/9001
    curl -s http://cns-test.idlab.uantwerpen.be:$PORT/knock/9002
    curl -s http://cns-test.idlab.uantwerpen.be:$PORT/knock/9003
    curl -s http://cns-test.idlab.uantwerpen.be:$PORT/flag
    echo
  fi
done

