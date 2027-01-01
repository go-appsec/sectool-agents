#!/bin/sh
# health gate: the UDP echo answers a datagram
echo ping | nc -u -w 2 app 9999 | grep -q ping
