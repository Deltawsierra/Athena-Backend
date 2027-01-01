#!/bin/bash
# tools/on_a_far_day.sh YYYY-MM-DD COMMAND...
#
# Runs COMMAND, and every program it starts, on that day (UTC, the hour as now), so that a leap day, the turn of a
# year or 20 January 2038 is tried before it comes:
#
#   sudo tools/on_a_far_day.sh 2028-02-29 python -m pytest tests/
#
# Only what a program reads as the date is moved. Waits, timeouts and the steady clock stay as they are, and so does
# the date the system writes on a file: what judges a file's age by the clock sees a file made on the real day.
# The machine's own clock and its /etc are not touched: the change is seen by this run alone, and several runs can
# stand beside each other. Needs Linux, root, gcc and unshare. Ends with 97 where the day could not be set, and with
# COMMAND's own number otherwise.
set -u
[ $# -ge 2 ] || { echo "usage: $0 YYYY-MM-DD COMMAND..." >&2; exit 97; }
day=$1; shift
[[ $day =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "not a day: $day" >&2; exit 97; }
there=$(date -u -d "$day" +%s) && here=$(date -u -d "$(date -u +%F)" +%s) || exit 97
# Asked before anything runs: unshare's own ending, 1, would read as COMMAND's.
unshare -m true || { echo "a day of its own needs Linux, root and unshare; on many machines: sudo $0 ..." >&2; exit 97; }
work=$(mktemp -d) || exit 97
trap 'rm -rf -- "${work:?}"' EXIT
mkdir "$work/up" "$work/work" && cat > "$work/day.c" <<'C' || exit 97
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/time.h>
#include <time.h>
int clock_gettime(clockid_t id, struct timespec *t) {
  static int (*real)(clockid_t, struct timespec *);
  if (!real) real = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
  int r = real(id, t);
  if (r == 0 && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE)) t->tv_sec += AHEAD;
  return r;
}
time_t time(time_t *out) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); if (out) *out = t.tv_sec; return t.tv_sec; }
int gettimeofday(struct timeval *v, void *z) {
  struct timespec t; clock_gettime(CLOCK_REALTIME, &t); v->tv_sec = t.tv_sec; v->tv_usec = t.tv_nsec / 1000; return 0;
}
C
gcc -O2 -shared -fPIC "-DAHEAD=($((there - here))L)" -o "$work/day.so" "$work/day.c" -ldl && chmod 755 "$work" || exit 97
echo "$work/day.so" > "$work/up/ld.so.preload" || exit 97
# Named in a view of /etc that only this run has: a program started with an emptied environment is on that day too.
unshare -m bash -c 'w=$1; shift; mount -t overlay overlay -o "lowerdir=/etc,upperdir=$w/up,workdir=$w/work" /etc || exit 97; exec "$@"' _ "$work" "$@"
