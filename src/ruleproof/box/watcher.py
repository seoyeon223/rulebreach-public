"""Runs beside one container of the target and shares its processes: attaches strace to them while the scan asks.

Reading every call slows a program down several times, so it is done only while /rp/on exists.
"""

import os
import signal
import subprocess
import sys
import time

ON, STRACE = "/rp/on", ["/rp/ld", "--library-path", "/rp/lib", "/rp/strace", "-f", "-qq", "-s", "4096", "-yy",
                        "-e", "signal=none", "-e", "trace=execve,?open,openat,sendto,write,writev,sendmsg"]


def others(mine):
    return [int(p) for p in os.listdir("/proc") if p.isdigit() and int(p) not in mine]


def attached(pid):
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8") as f:
            return "TracerPid:\t0\n" not in f.read()
    except OSError:  # it has ended
        return True


def main(pipe):
    while True:
        while not os.path.exists(ON):
            time.sleep(0.2)
        pids = others({os.getpid()})
        p = subprocess.Popen([*STRACE, "-o", pipe, *(x for pid in pids for x in ("-p", str(pid)))])
        end = time.time() + 8
        while time.time() < end and p.poll() is None and not all(map(attached, pids)):
            time.sleep(0.1)
        if p.poll() is None:
            with open(pipe, "w", encoding="utf-8") as f:
                f.write(f"rpi-ready {pipe}\n")
        while os.path.exists(ON):
            time.sleep(0.2)
        if p.poll() is None:
            p.send_signal(signal.SIGINT)  # lets go of the programs, which then run on
            p.wait()


main(sys.argv[1])
