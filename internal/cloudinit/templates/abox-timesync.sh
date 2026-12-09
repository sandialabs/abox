#!/bin/sh
# abox-timesync: step the system clock from the hardware RTC when they diverge.
#
# After host sleep (macOS Virtualization.framework pauses the VM), the guest
# system clock falls behind while the emulated RTC stays correct; Linux only
# reads the RTC at boot. The guest has no NTP path (default-deny egress), so
# resync from the RTC. hwclock is not present in Ubuntu cloud images
# (moved to util-linux-extra), so read sysfs directly.
set -eu

RTC=/sys/class/rtc/rtc0/since_epoch
[ -r "$RTC" ] || exit 0

# Only proceed if the RTC is kept in UTC (cloud images always are; an
# /etc/adjtime third line of LOCAL would mean a localtime RTC).
if [ -f /etc/adjtime ] && grep -q '^LOCAL$' /etc/adjtime; then
    exit 0
fi

rtc=$(cat "$RTC" 2>/dev/null) || exit 0  # EINVAL when the RTC is unset
case "$rtc" in '' | *[!0-9]*) exit 0 ;; esac

now=$(date -u +%s)
diff=$((rtc - now))
abs=$diff
[ "$abs" -lt 0 ] && abs=$((0 - abs))

# RTC has 1s resolution and the two reads are not atomic; within 2s is noise.
# Step (not slew): post-sleep drift can be hours.
if [ "$abs" -gt 2 ]; then
    date -u -s "@$rtc" > /dev/null
    echo "stepped system clock by ${diff}s to match RTC (epoch ${rtc})"
fi
