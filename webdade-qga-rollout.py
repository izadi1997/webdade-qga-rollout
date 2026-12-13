#!/usr/bin/env python3
"""webdade-qga-rollout.py - copy a local BAT into running Windows VMs of THIS
Compute Resource through the QEMU Guest Agent and run it as
    cmd.exe /d /c <guest-bat-path> /apply

Python 3 standard library + the host's virsh only. Nothing host specific is
stored in this file. The BAT is transferred byte for byte and never parsed.

  pilot      : webdade-qga-rollout.py BAT --vm UUID
  whole CR   : webdade-qga-rollout.py BAT --all-windows [--concurrency 2]
  wait mode  : ... --all-windows --watch-minutes 240   (also takes VMs that boot later)
  resume     : webdade-qga-rollout.py --resume          (never starts a new job)
  everything : webdade-qga-rollout.py BAT --all-windows --power-cycle
               powers every running Windows VM off (shutdown, destroy after --grace),
               then starts them in batches of --concurrency and runs the BAT on each
               as soon as its guest agent answers. The next batch starts when the previous one
               finished or after --batch-interval seconds. Run it again to continue after an interruption.
"""
import argparse
import base64
import concurrent.futures
import csv
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

VIRSH = os.environ.get("WD_VIRSH", "virsh")
URI = "qemu:///system"
NEEDED = ("guest-get-osinfo", "guest-file-open", "guest-file-write", "guest-file-read",
          "guest-file-close", "guest-exec", "guest-exec-status")
UUID_RX = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
WINDOWS_VERSION = "2025"   # set from --windows-version
SERVER_BUILDS = {"2025": "26100", "2022": "20348", "2019": "17763", "2016": "14393"}
STOP = threading.Event()
PRINT_LOCK = threading.Lock()

# status values written to the per-VM state file
S_SKIPPED, S_FAILED, S_RUNNING, S_COMPLETED = "skipped", "failed", "running", "completed"
S_RIGHTS, S_LOST, S_EXEC_UNKNOWN = "insufficient-rights", "lost", "exec-unknown"
S_INTERRUPTED = "interrupted"


class AgentError(Exception):
    pass


def log(msg):
    with PRINT_LOCK:
        print(time.strftime("%H:%M:%S ") + msg, flush=True)


def virsh(*args, timeout=60):
    try:
        r = subprocess.run([VIRSH, "-c", URI, *args], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", "virsh timed out"
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def qga(uuid, command, arguments=None, timeout=30):
    payload = {"execute": command}
    if arguments is not None:
        payload["arguments"] = arguments
    rc, out, err = virsh("qemu-agent-command", "--timeout", str(timeout), uuid, json.dumps(payload),
                         timeout=timeout + 20)
    if rc != 0:
        raise AgentError(err or out or "virsh exit %d" % rc)
    try:
        return json.loads(out)["return"]
    except (ValueError, KeyError):
        raise AgentError("unexpected agent reply: %r" % out[:200])


def list_domains():
    rc, out, err = virsh("list", "--all", "--uuid", "--name")
    if rc != 0:
        sys.exit("cannot list domains on %s: %s" % (URI, err))
    doms = []
    for line in out.splitlines():
        parts = line.split(None, 1)
        if parts and UUID_RX.match(parts[0]):
            doms.append((parts[0].lower(), parts[1].strip() if len(parts) > 1 else parts[0]))
    return doms


def domstate(uuid):
    rc, out, _ = virsh("domstate", uuid)
    return out.strip() if rc == 0 else "unknown"


def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


class Job:
    def __init__(self, run_dir, uuid, name):
        self.path = os.path.join(run_dir, uuid + ".json")
        self.out_path = os.path.join(run_dir, uuid + ".out.txt")
        self.st = load_json(self.path) or {"uuid": uuid, "name": name, "status": None}
        self.st["name"] = name or self.st.get("name")

    def set(self, **kw):
        self.st.update(kw)
        self.st["updated"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        save_json(self.path, self.st)

    @property
    def uuid(self):
        return self.st["uuid"]


def classify(job):
    """Return None when the VM is a usable Windows guest, else a skip reason."""
    u = job.uuid
    state = domstate(u)
    if state != "running":
        return "powered-off (libvirt state: %s)" % state
    try:
        qga(u, "guest-ping", timeout=10)
    except AgentError as e:
        return "guest agent not responding: %s" % str(e)[:160]
    try:
        osinfo = qga(u, "guest-get-osinfo", timeout=15)
    except AgentError as e:
        return "cannot classify OS (guest-get-osinfo failed): %s" % str(e)[:160]
    job.set(os=osinfo.get("pretty-name") or osinfo.get("name"), os_id=osinfo.get("id"),
            os_build=osinfo.get("kernel-release"))
    if osinfo.get("id") != "mswindows":
        return "non-Windows guest (%s)" % (osinfo.get("id") or "unknown id")
    if WINDOWS_VERSION != "any":
        # older agents report version-id "2022" on Server 2025, so the build number decides when it is known
        pretty = (osinfo.get("pretty-name") or "").strip()
        is_server = osinfo.get("variant-id") == "server" or "server" in pretty.lower()
        build = SERVER_BUILDS.get(WINDOWS_VERSION)
        if build:
            match = str(osinfo.get("kernel-release")) == build
        else:
            match = ("Server " + WINDOWS_VERSION) in pretty
        if not (is_server and match):
            return "Windows, but not Windows Server %s (%s, build %s)" % (WINDOWS_VERSION, pretty or "unknown", osinfo.get("kernel-release"))
    try:
        info = qga(u, "guest-info", timeout=15)
        enabled = {c["name"] for c in info.get("supported_commands", []) if c.get("enabled")}
    except (AgentError, TypeError, KeyError) as e:
        return "cannot read agent command list: %s" % str(e)[:160]
    missing = [c for c in NEEDED if c not in enabled]
    if missing:
        return "guest agent lacks required commands: %s" % ", ".join(missing)
    return None


def guest_exec_wait(uuid, args, wait=60):
    """Short helper command (never the BAT). Returns (exitcode, stdout+stderr)."""
    pid = qga(uuid, "guest-exec", {"path": "cmd.exe", "arg": args, "capture-output": True})["pid"]
    end = time.time() + wait
    while time.time() < end:
        s = qga(uuid, "guest-exec-status", {"pid": pid})
        if s.get("exited"):
            data = base64.b64decode(s.get("out-data", "")) + base64.b64decode(s.get("err-data", ""))
            return s.get("exitcode"), data.decode("utf-8", "replace")
        time.sleep(1)
    raise AgentError("helper command did not finish in %ds" % wait)


def transfer(job, data, host_sha, chunk):
    u = job.uuid
    rc, out = guest_exec_wait(u, ["/d", "/c", "echo %SystemRoot%"])
    sysroot = out.strip().splitlines()[0].strip() if out.strip() else ""
    if not re.match(r"^[A-Za-z]:\\[\w.\\-]+$", sysroot):
        raise AgentError("unexpected %%SystemRoot%% value: %r" % sysroot[:80])
    dst = sysroot + "\\Temp\\wd-rollout-%s-%s.bat" % (host_sha[:8], os.urandom(6).hex())
    job.set(guest_path=dst)
    handle = qga(u, "guest-file-open", {"path": dst, "mode": "wb"})
    written = 0
    try:
        for off in range(0, len(data), chunk):
            part = data[off:off + chunk]
            while part:
                r = qga(u, "guest-file-write", {"handle": handle, "buf-b64": base64.b64encode(part).decode()})
                n = int(r.get("count", 0))
                if n <= 0 or n > len(part):
                    raise AgentError("guest-file-write returned count=%r for %d bytes" % (r.get("count"), len(part)))
                written += n
                part = part[n:]
    finally:
        try:
            qga(u, "guest-file-close", {"handle": handle})
        except AgentError as e:
            if written == len(data):
                raise AgentError("guest-file-close failed: %s" % e)
    if written != len(data):
        raise AgentError("wrote %d of %d bytes" % (written, len(data)))
    # read the guest file back and hash it on the host (independent of guest tools)
    handle = qga(u, "guest-file-open", {"path": dst, "mode": "rb"})
    h = hashlib.sha256()
    size = 0
    try:
        while True:
            r = qga(u, "guest-file-read", {"handle": handle, "count": 65536})
            buf = base64.b64decode(r.get("buf-b64", ""))
            h.update(buf)
            size += len(buf)
            if r.get("eof") or not buf:
                break
            if size > len(data):
                break
    finally:
        try:
            qga(u, "guest-file-close", {"handle": handle})
        except AgentError:
            pass
    guest_sha = h.hexdigest()
    job.set(bytes_written=written, guest_size=size, guest_sha256=guest_sha, hash_ok=(guest_sha == host_sha and size == len(data)))
    return dst


SUMMARY_RX = re.compile(r"^(RESULT|CLEANUP|RETURN|UPDATE|IIS|REBOOT|Report)\s*:\s*(.*)$")


def parse_output(text):
    info = {"updates": []}
    for line in text.splitlines():
        line = line.strip()
        m = SUMMARY_RX.match(line)
        if m:
            key, val = m.group(1).lower(), m.group(2).strip()
            if key == "update":
                info["updates"].append(val)
            else:
                info[key] = val
        m = re.match(r"^Webdade-Miner-Remediation finished with exit code (-?\d+)", line)
        if m:
            info["bat_reported_exit"] = int(m.group(1))
    return info


def poll(job, deadline, interval):
    """Poll an already started guest PID. Never starts anything."""
    u, pid = job.uuid, job.st["pid"]
    errors = 0
    while True:
        if STOP.is_set():
            job.set(status=S_RUNNING, note="controller interrupted; job may still be running in the guest - use --resume")
            return
        if time.time() > deadline:
            job.set(status=S_RUNNING, note="controller poll timeout; this does NOT mean the BAT stopped - use --resume")
            return
        try:
            s = qga(u, "guest-exec-status", {"pid": pid}, timeout=30)
            errors = 0
        except AgentError as e:
            msg = str(e)
            if re.search(r"PID \d+ does not exist|does not exist", msg):
                job.set(status=S_LOST, note="guest agent no longer knows PID %s (agent restart or VM reboot?). Result unknown; "
                        "check C:\\ProgramData\\Webdade-IR\\Reports in the guest. Not re-run automatically." % pid, error=msg[:300])
                return
            if domstate(u) != "running":
                job.set(status=S_INTERRUPTED, error=msg[:300],
                        note="VM was powered off while PID %s was running; the job did not finish" % pid)
                return
            errors += 1
            job.set(status=S_RUNNING, last_poll_error=msg[:300], poll_errors=errors)
            STOP.wait(interval)
            continue
        if not s.get("exited"):
            if job.st.get("status") != S_RUNNING:
                job.set(status=S_RUNNING)
            STOP.wait(interval)
            continue
        out = base64.b64decode(s.get("out-data", ""))
        err = base64.b64decode(s.get("err-data", ""))
        with open(job.out_path, "wb") as f:
            f.write(out)
            if err:
                f.write(b"\r\n----- STDERR -----\r\n" + err)
        text = (out + b"\n" + err).decode("utf-8", "replace")
        info = parse_output(text)
        code = s.get("exitcode")
        status = S_COMPLETED
        if code == 5 or "Requesting Administrator rights" in text or "Administrator rights are required" in text \
                or "requires an elevated" in text:
            status = S_RIGHTS
        job.set(status=status, exit_code=code, finished=time.strftime("%Y-%m-%dT%H:%M:%S%z"), report=info,
                output_file=job.out_path, output_truncated=bool(s.get("out-truncated") or s.get("err-truncated")),
                note="" if status == S_COMPLETED else "BAT did not run elevated; nothing was changed by it")
        return


def process_vm(run_dir, uuid, name, data, host_sha, opts, power_cycled=False):
    """power_cycled=True: the VM was seen powered off since the last attempt, so an
    earlier unfinished guest job cannot be alive any more and a new one is no duplicate."""
    job = Job(run_dir, uuid, name)
    st = job.st.get("status")
    try:
        if power_cycled and st in (S_RUNNING, S_LOST, S_EXEC_UNKNOWN, S_INTERRUPTED):
            prev = job.st.get("previous_attempts", [])
            prev.append({"pid": job.st.get("pid"), "status": st, "started": job.st.get("started")})
            job.set(previous_attempts=prev, status=S_INTERRUPTED, pid=None)
            st = S_INTERRUPTED
        if job.st.get("pid") is not None and st in (S_RUNNING, None):
            log("%s: job already started earlier (PID %s) - polling it, not starting a new one" % (uuid, job.st["pid"]))
            poll(job, time.time() + opts.poll_timeout, opts.poll_interval)
            return job.st
        if st in (S_COMPLETED, S_RIGHTS, S_LOST, S_EXEC_UNKNOWN) and not opts.rerun:
            log("%s: already handled in this run directory (status %s) - not started again" % (uuid, st))
            return job.st
        reason = classify(job)
        if reason:
            job.set(status=S_SKIPPED, note=reason)
            log("%s: SKIPPED - %s" % (uuid, reason))
            return job.st
        job.set(status=None, note="", pid=None, exit_code=None, hash_ok=None, host_sha256=host_sha, host_size=len(data))
        dst = transfer(job, data, host_sha, opts.chunk)
        if not job.st.get("hash_ok"):
            job.set(status=S_FAILED, note="SHA-256 mismatch after copy (guest %s) - BAT was NOT executed" % job.st.get("guest_sha256"))
            log("%s: FAILED - hash mismatch, not executed" % uuid)
            return job.st
        # marker first: if the controller dies between guest-exec and saving the PID we must not start a duplicate
        job.set(status=S_EXEC_UNKNOWN, note="guest-exec was being issued; PID not recorded yet")
        r = qga(uuid, "guest-exec", {"path": "cmd.exe", "arg": ["/d", "/c", dst, "/apply"], "capture-output": True})
        job.set(status=S_RUNNING, pid=r["pid"], started=time.strftime("%Y-%m-%dT%H:%M:%S%z"), note="",
                command="cmd.exe /d /c %s /apply" % dst)
        log("%s (%s): copied %d bytes, hash OK, started PID %s" % (uuid, job.st.get("os"), len(data), r["pid"]))
        poll(job, time.time() + opts.poll_timeout, opts.poll_interval)
        if job.st["status"] in (S_COMPLETED, S_RIGHTS) and not opts.keep_guest_file:
            try:
                guest_exec_wait(uuid, ["/d", "/c", "del", "/f", "/q", dst], wait=30)
                job.set(guest_file_removed=True)
            except AgentError:
                job.set(guest_file_removed=False)
        log("%s: %s exit=%s" % (uuid, job.st["status"], job.st.get("exit_code")))
    except AgentError as e:
        if job.st.get("status") == S_EXEC_UNKNOWN:
            job.set(note="guest-exec call failed or its reply was lost: %s. A job MAY be running; not re-run automatically." % str(e)[:300])
        elif job.st.get("pid") is not None:
            job.set(status=S_RUNNING, last_poll_error=str(e)[:300])
        else:
            job.set(status=S_FAILED, note=str(e)[:400])
        log("%s: %s - %s" % (uuid, job.st["status"], str(e)[:200]))
    except Exception as e:  # keep the PID/state whatever happens
        job.set(controller_error=repr(e)[:400])
        if job.st.get("pid") is None and job.st.get("status") != S_EXEC_UNKNOWN:
            job.set(status=S_FAILED, note=repr(e)[:400])
        log("%s: controller error %r" % (uuid, e))
    return job.st


def running_set():
    rc, out, err = virsh("list", "--uuid", "--state-running")
    if rc != 0:
        raise AgentError("virsh list failed: %s" % err)
    return {x.strip().lower() for x in out.split()}


def power_cycle(run_dir, names, data, host_sha, opts):
    """Power off every running Windows VM, then start them in batches and run the BAT at boot."""
    tfile = os.path.join(run_dir, "power-cycle-targets.json")
    targets = load_json(tfile)
    if targets is None:
        targets = []
        for u in sorted(running_set()):
            job = Job(run_dir, u, names.get(u, u))
            if job.st.get("status") in (S_COMPLETED, S_RIGHTS) and not opts.rerun:
                log("%s: already completed with this BAT - left running, not power-cycled" % u)
                continue
            if job.st.get("status") == S_RUNNING and job.st.get("pid") is not None:
                log("%s: a job is running in it right now - left alone (use --resume for it)" % u)
                continue
            reason = classify(job)
            if reason:
                job.set(status=S_SKIPPED, note=reason + " - left running, not power-cycled")
                log("%s: not a target - %s" % (u, reason))
                continue
            targets.append(u)
        save_json(tfile, targets)
        log("power-off: %d Windows VM(s): shutdown now, destroy after %ds" % (len(targets), opts.grace))
        for u in targets:
            virsh("shutdown", u, timeout=60)
        end = time.time() + opts.grace
        while time.time() < end and (set(targets) & running_set()) and not STOP.is_set():
            STOP.wait(10)
        if STOP.is_set():
            log("interrupted during power-off; run the same command again to continue")
            return
        for u in sorted(set(targets) & running_set()):
            rc, _, err = virsh("destroy", u, timeout=120)
            log("%s: destroyed (did not shut down in time)%s" % (u, "" if rc == 0 else " FAILED: " + err))
    else:
        log("continuing an earlier power-cycle run: %d target(s) in %s" % (len(targets), tfile))
    todo = []
    for u in targets:
        st = Job(run_dir, u, names.get(u, u)).st.get("status")
        if st in (S_COMPLETED, S_RIGHTS) and not opts.rerun:
            continue
        todo.append(u)
    log("start phase: %d VM(s) in batches of %d" % (len(todo), opts.concurrency))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(todo))) as ex:
        for i in range(0, len(todo), opts.concurrency):
            if STOP.is_set():
                break
            batch = todo[i:i + opts.concurrency]
            batch_start = time.time()
            waiting = []
            for u in batch:
                job = Job(run_dir, u, names.get(u, u))
                if u in running_set():
                    if job.st.get("status") == S_RUNNING and job.st.get("pid") is not None:
                        ex.submit(process_vm, run_dir, u, names.get(u, u), data, host_sha, opts)  # only polls
                        continue
                    log("%s: is already running again (started by someone else) - taking it as booted" % u)
                else:
                    rc, _, err = virsh("start", u, timeout=120)
                    if rc != 0:
                        job.set(status=S_FAILED, note="virsh start failed: %s" % err[:300])
                        log("%s: START FAILED - %s" % (u, err[:200]))
                        continue
                    log("%s: started" % u)
                waiting.append(u)
            futures = []
            end = time.time() + opts.boot_wait
            while waiting and time.time() < end and not STOP.is_set():
                for u in list(waiting):
                    try:
                        qga(u, "guest-ping", timeout=5)
                    except AgentError:
                        continue
                    waiting.remove(u)
                    futures.append(ex.submit(process_vm, run_dir, u, names.get(u, u), data, host_sha, opts, True))
                STOP.wait(5)
            for u in waiting:
                Job(run_dir, u, names.get(u, u)).set(status=S_SKIPPED, pid=None,
                    note="guest agent did not answer within %ds after start; VM left running, BAT not executed" % opts.boot_wait)
                log("%s: agent did not answer after start - left running, BAT NOT executed" % u)
            while not STOP.is_set() and time.time() < batch_start + opts.batch_interval:
                if all(f.done() for f in futures):
                    break
                STOP.wait(5)
            write_summary(run_dir)
            log("batch %d of %d handed over" % (i // opts.concurrency + 1, (len(todo) + opts.concurrency - 1) // opts.concurrency))
    off = sorted(set(targets) - running_set())
    if off:
        log("WARNING: %d target VM(s) are still powered off: %s" % (len(off), " ".join(off)))
        log("run the same command again to continue with them")


def write_summary(run_dir):
    rows = []
    for fn in sorted(os.listdir(run_dir)):
        if fn.endswith(".json") and UUID_RX.match(fn[:-5]):
            st = load_json(os.path.join(run_dir, fn))
            if st:
                rows.append(st)
    save_json(os.path.join(run_dir, "summary.json"), rows)
    cols = ["name", "uuid", "status", "os", "bytes_written", "hash_ok", "pid", "exit_code", "result", "cleanup",
            "updates", "iis", "reboot", "guest_report", "note"]
    with open(os.path.join(run_dir, "summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for st in rows:
            rep = st.get("report") or {}
            w.writerow([st.get("name"), st.get("uuid"), st.get("status"), st.get("os"), st.get("bytes_written"),
                        st.get("hash_ok"), st.get("pid"), st.get("exit_code"), rep.get("result"), rep.get("cleanup"),
                        " | ".join(rep.get("updates", [])), rep.get("iis"), rep.get("reboot"), rep.get("report"),
                        st.get("note")])
    counts = {}
    lines = []
    for st in rows:
        counts[st.get("status")] = counts.get(st.get("status"), 0) + 1
        rep = st.get("report") or {}
        lines.append("%s  %-19s exit=%-4s hash_ok=%-5s pid=%-6s %s" % (
            st.get("uuid"), st.get("status"), st.get("exit_code"), st.get("hash_ok"), st.get("pid"), st.get("os") or ""))
        for k in ("result", "cleanup", "iis", "reboot"):
            if rep.get(k):
                lines.append("      %-8s: %s" % (k.upper(), rep[k]))
        for u in rep.get("updates", []):
            lines.append("      UPDATE  : %s" % u)
        if st.get("note"):
            lines.append("      note    : %s" % st["note"])
    head = "Totals: " + ", ".join("%s=%d" % (k, v) for k, v in sorted(counts.items(), key=lambda x: str(x[0])))
    text = head + "\n" + "\n".join(lines) + "\n"
    with open(os.path.join(run_dir, "summary.txt"), "w") as f:
        f.write(text)
    return text


def main():
    ap = argparse.ArgumentParser(description="Roll a BAT out to Windows guests of the local CR via QEMU Guest Agent (/apply).")
    ap.add_argument("bat", nargs="?", help="local path of the BAT (transferred byte for byte)")
    scope = ap.add_mutually_exclusive_group()
    scope.add_argument("--vm", metavar="UUID", help="pilot: one VM of this CR")
    scope.add_argument("--all-windows", action="store_true", help="every running Windows Server VM of this CR that matches --windows-version")
    scope.add_argument("--resume", action="store_true", help="only re-check jobs that were already started; starts nothing")
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--state-dir", default="/var/lib/webdade-qga-rollout")
    ap.add_argument("--poll-timeout", type=int, default=6 * 3600, help="seconds the controller waits per VM (default 21600)")
    ap.add_argument("--poll-interval", type=int, default=15)
    ap.add_argument("--chunk", type=int, default=32768, help="raw bytes per guest-file-write")
    ap.add_argument("--watch-minutes", type=int, default=0,
                    help="with --all-windows: keep watching this long for VMs that are off / not booted yet and run them when their agent answers")
    ap.add_argument("--after-power-cycle", action="store_true",
                    help="with --all-windows: touch a VM only after it has been seen powered off and came up again "
                         "(VMs running now are left alone until then). Needs --watch-minutes")
    ap.add_argument("--power-cycle", action="store_true",
                    help="with --all-windows: power all running Windows VMs off, then start them in batches of "
                         "--concurrency and run the BAT on each at boot. CAUSES DOWNTIME FOR EVERY WINDOWS VM")
    ap.add_argument("--grace", type=int, default=150, help="seconds to wait for a clean shutdown before destroy (default 150)")
    ap.add_argument("--batch-interval", type=int, default=600,
                    help="power-cycle: start the next batch when the current one finished or after this many seconds, "
                         "whichever comes first (default 600; the BAT keeps running and is still polled)")
    ap.add_argument("--boot-wait", type=int, default=900, help="seconds to wait for the guest agent after a start (default 900)")
    ap.add_argument("--windows-version", default="2025",
                    help="only touch Windows Server of this version, as reported by the guest agent (default 2025; 'any' = every Windows)")
    ap.add_argument("--rerun", action="store_true", help="run again on VMs already completed with this exact BAT")
    ap.add_argument("--keep-guest-file", action="store_true")
    opts = ap.parse_args()
    global WINDOWS_VERSION
    WINDOWS_VERSION = opts.windows_version
    if not (opts.vm or opts.all_windows or opts.resume):
        ap.error("choose exactly one scope: --vm UUID, --all-windows or --resume")
    if (opts.power_cycle or opts.after_power_cycle) and not opts.all_windows:
        ap.error("--power-cycle / --after-power-cycle need --all-windows")
    if opts.concurrency < 1 or opts.chunk < 1024 or opts.chunk > 60000:
        ap.error("--concurrency must be >=1 and --chunk between 1024 and 60000")
    if os.geteuid() != 0:
        sys.exit("run as root on the Compute Resource")
    rc, _, err = virsh("uri")
    if rc != 0:
        sys.exit("no access to %s: %s" % (URI, err))
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    os.makedirs(opts.state_dir, mode=0o700, exist_ok=True)

    if opts.resume:
        dirs = [os.path.join(opts.state_dir, d) for d in sorted(os.listdir(opts.state_dir))]
        if opts.bat:
            with open(opts.bat, "rb") as f:
                dirs = [os.path.join(opts.state_dir, hashlib.sha256(f.read()).hexdigest()[:16])]
        for run_dir in [d for d in dirs if os.path.isdir(d)]:
            jobs = []
            for fn in sorted(os.listdir(run_dir)):
                if fn.endswith(".json") and UUID_RX.match(fn[:-5]):
                    j = Job(run_dir, fn[:-5], None)
                    if j.st.get("status") == S_RUNNING and j.st.get("pid") is not None:
                        jobs.append(j)
            log("%s: %d job(s) to re-check" % (run_dir, len(jobs)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(jobs))) as ex:
                for j in jobs:
                    ex.submit(poll, j, time.time() + opts.poll_timeout, opts.poll_interval)
            print(write_summary(run_dir))
        return 0

    if not opts.bat:
        ap.error("BAT path is required")
    with open(opts.bat, "rb") as f:
        data = f.read()
    if not data:
        sys.exit("BAT file is empty")
    host_sha = hashlib.sha256(data).hexdigest()
    run_dir = os.path.join(opts.state_dir, host_sha[:16])
    os.makedirs(run_dir, mode=0o700, exist_ok=True)
    log("BAT %s: %d bytes, SHA-256 %s" % (opts.bat, len(data), host_sha))
    log("state and output: %s" % run_dir)

    names = dict(list_domains())
    if opts.vm:
        u = opts.vm.lower()
        if u not in names:
            sys.exit("VM %s is not defined on this Compute Resource (wrong CR?)" % opts.vm)
        process_vm(run_dir, u, names[u], data, host_sha, opts)
    elif opts.power_cycle:
        power_cycle(run_dir, names, data, host_sha, opts)
    elif opts.after_power_cycle:
        if not opts.watch_minutes:
            ap.error("--after-power-cycle needs --watch-minutes")
        end = time.time() + opts.watch_minutes * 60
        seen_off, handled, inflight, last_sum = set(), set(), {}, 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=opts.concurrency) as ex:
            first = True
            while not STOP.is_set() and time.time() < end:
                rc, out, _ = virsh("list", "--uuid", "--state-running")
                if rc != 0:
                    STOP.wait(5)
                    continue
                running = {x.strip().lower() for x in out.split()}
                for u, n in list_domains():
                    if u not in running:
                        seen_off.add(u)
                        handled.discard(u)
                        continue
                    if u in inflight and not inflight[u].done():
                        continue
                    if first:
                        st = Job(run_dir, u, n).st
                        if st.get("status") == S_RUNNING and st.get("pid") is not None:
                            inflight[u] = ex.submit(process_vm, run_dir, u, n, data, host_sha, opts)  # only polls
                        continue
                    if u not in seen_off or u in handled:
                        continue
                    try:
                        qga(u, "guest-ping", timeout=5)
                    except AgentError:
                        continue
                    handled.add(u)
                    log("%s: came up after power-off - queued" % u)
                    inflight[u] = ex.submit(process_vm, run_dir, u, n, data, host_sha, opts, True)
                first = False
                if time.time() - last_sum > 60:
                    write_summary(run_dir)
                    last_sum = time.time()
                STOP.wait(5)
    else:
        handled = set()
        end = time.time() + opts.watch_minutes * 60
        with concurrent.futures.ThreadPoolExecutor(max_workers=opts.concurrency) as ex:
            first = True
            while not STOP.is_set():
                for u, n in list_domains():
                    if u in handled:
                        continue
                    if not first or opts.watch_minutes:
                        # watch mode: take a VM only once it is up and its agent answers
                        ready = domstate(u) == "running"
                        if ready:
                            try:
                                qga(u, "guest-ping", timeout=5)
                            except AgentError:
                                ready = False
                        if not ready and time.time() < end:
                            continue
                    handled.add(u)
                    ex.submit(process_vm, run_dir, u, n, data, host_sha, opts)
                first = False
                if time.time() >= end:
                    break
                STOP.wait(20)
    print(write_summary(run_dir))
    log("summary: %s/summary.txt  (csv/json next to it)" % run_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
