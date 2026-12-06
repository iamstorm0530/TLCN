#!/bin/sh
# Run as the monitor user. flock is held by the caller to prevent duplicates.
umask 077
cd /home/monitor/tlcn/runtime || exit 1
while :; do
    /usr/bin/python3 alert_notifier.py >> live/alert-notifier.log 2>&1
    sleep 10
done
