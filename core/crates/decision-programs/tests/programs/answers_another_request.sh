#!/bin/sh
# Answers the request with ID 9, which nobody sent.
printf '\012\000\000\000\011\000\000\000\000\000\000\000\000\001'
exec /bin/sleep 60
