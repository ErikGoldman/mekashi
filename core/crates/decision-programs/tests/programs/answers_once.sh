#!/bin/sh
# Answers the request with ID 1 with Delete, and then stops.
printf '\012\000\000\000\001\000\000\000\000\000\000\000\000\001'
/usr/bin/head -c 1 > /dev/null
