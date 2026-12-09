#!/bin/sh
#
#  Print the stacks of a process, and of the children which the process
#  forked.
#
#  A process can wait on a child which the process forked.
#  `fr_get_lsan_state()` in `src/lib/util/debug.c` forks a child, and reads a
#  pipe until the child writes to the pipe or exits.  When the child neither
#  writes to the pipe nor exits, the stack of the process shows only the
#  `read()` call.  The stack of the child shows why the child did not exit.
#
#  The script prints the stack of a child only when the child still runs the
#  program of the process.  A child which still runs the program of the
#  process did not call `exec` after the process forked the child.  A child
#  which runs another program, such as a shell or this script, has different
#  symbols from the program of the process.  Because the script passes the
#  program of the process to gdb, gdb would print a wrong stack for a child
#  which runs another program.
#
#  Because the script finds the children in `/proc`, the script prints only
#  the stack of the process on a system which does not have `/proc/<pid>/exe`.
#
#  The build's libtool replacement (jlibtool) runs `PANIC_ACTION` on a test
#  which has timed out.  A FreeRADIUS server binary runs `PANIC_ACTION` when
#  the binary crashes.  `%e` expands to the program which the process runs.
#  `%p` expands to the process ID (pid) of the process.
#
#  To use the script, set `PANIC_ACTION` in the environment of the CI
#  workflow:
#
#    PANIC_ACTION: "scripts/ci/panic-action.sh %e %p"
#
#  The comment above `timeout_action_run()` in `scripts/jlibtool.c` documents
#  `PANIC_ACTION`.
#

if [ $# -ne 2 ]; then
	echo "Usage: $0 <program> <pid>" >&2
	exit 64
fi

exe=$1
pid=$2

gdb -batch -x raddb/panic.gdb "$exe" "$pid"
ret=$?

program=$(readlink "/proc/$pid/exe" 2>/dev/null) || exit $ret

for dir in /proc/[0-9]*; do
	child=${dir#/proc/}

	ppid=$(sed -n 's/^PPid:[[:space:]]*//p' "$dir/status" 2>/dev/null)
	[ "$ppid" = "$pid" ] || continue

	[ "$(readlink "$dir/exe" 2>/dev/null)" = "$program" ] || continue

	echo "panic-action: Printing stack of process $child, which process $pid forked" >&2
	gdb -batch -x raddb/panic.gdb "$exe" "$child"
done

exit $ret
