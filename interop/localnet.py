"""What the local network tests share: building, a network's files, processes, checks.

Standard library only. Everything a run writes goes under one work directory, every
process it starts is stopped when the run ends, and every wait has a limit.
"""

import atexit
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The workspace's minimal preset, as `.github/workflows/rust.yml` names it.
MINIMAL = "verity-types/minimal,verity-chain/minimal,verity-validator/minimal,verity-node/minimal,verity/minimal"
VERITY = os.path.join(REPO, "target", "release", "verity")
INJECT = os.path.join(REPO, "target", "release", "examples", "inject")
HOST = "127.0.0.1"
# A run may fill its work directory this far before it is stopped.
MAX_WORK_BYTES = 2 * 1024**3

_processes = []


def log(message):
    print(f"[{time.strftime('%H:%M:%S')}] {message}", flush=True)


def run(command, timeout, cwd=None, env=None, quiet=False):
    """Run a command to its end. Its output is returned, and shown if it fails."""
    done = subprocess.run(
        command, cwd=cwd, env=env, timeout=timeout, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if done.returncode != 0 and not quiet:
        sys.stderr.write(done.stdout[-4000:])
    return done


def build_verity():
    log("building verity (release, minimal preset)")
    done = run(
        ["cargo", "build", "--release", "--locked", "-p", "verity", "--features", "minimal",
         "--bin", "verity", "--example", "inject"],
        timeout=3600, cwd=REPO,
    )
    if done.returncode != 0:
        raise SystemExit("verity did not build")


def fresh_dir(path):
    """An empty directory at `path`, which must be inside a directory named `work`."""
    if os.path.basename(os.path.dirname(os.path.abspath(path))) != "work" and \
            os.path.basename(os.path.abspath(path)) != "work":
        raise SystemExit(f"refusing to clear {path}: not a work directory")
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def dir_bytes(path):
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def get(url, timeout=3):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.read().decode()


def get_json(url, timeout=3):
    try:
        return json.loads(get(url, timeout))
    except (urllib.error.URLError, OSError, ValueError):
        return None


def wait_until(what, check, timeout, interval=0.5):
    """Call `check` until it returns something true; that, or None when time ran out."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            value = check()
        except Exception:  # a node that is not up yet
            value = None
        if value:
            return value
        time.sleep(interval)
    log(f"timed out after {timeout} s: {what}")
    return None


class Process:
    """A program this run started, with its output in a file."""

    def __init__(self, name, command, log_path, env=None, cwd=None):
        self.name = name
        self.command = command
        self.log_path = log_path
        self.env = env
        self.cwd = cwd
        self.process = None

    def start(self):
        out = open(self.log_path, "ab")
        out.write(f"\n==== start {time.strftime('%H:%M:%S')}: {' '.join(self.command)}\n".encode())
        out.flush()
        environment = dict(os.environ)
        environment.update(self.env or {})
        self.process = subprocess.Popen(
            self.command, stdout=out, stderr=subprocess.STDOUT, env=environment, cwd=self.cwd,
        )
        _processes.append(self)
        return self

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def stop(self, sig=signal.SIGTERM, wait=8):
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.send_signal(sig)
            try:
                self.process.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self in _processes:
            _processes.remove(self)

    def kill(self):
        self.stop(sig=signal.SIGKILL)

    def rss_kib(self):
        if not self.alive():
            return None
        done = run(["ps", "-o", "rss=", "-p", str(self.process.pid)], timeout=5, quiet=True)
        try:
            return int(done.stdout.strip())
        except ValueError:
            return None

    def log_text(self):
        try:
            with open(self.log_path, errors="replace") as file:
                return file.read()
        except OSError:
            return ""


def stop_all():
    for process in list(_processes):
        try:
            process.stop(wait=5)
        except Exception:
            pass


atexit.register(stop_all)
signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))

ANSI = re.compile(r"\x1b\[[0-9;]*m")


class VerityNode(Process):
    """One `verity run`. Ports are `base`..`base + 5`."""

    def __init__(self, name, network_dir, work, base_port, keys=None, node_key=None,
                 transport="both", bootnodes=(), in_memory=False, extra=()):
        self.base = base_port
        self.api = f"http://{HOST}:{base_port + 5}"
        self.datadir = os.path.join(work, name)
        command = [
            VERITY, "run",
            "--config", os.path.join(network_dir, "config.yaml"),
            "--genesis", os.path.join(network_dir, "genesis.ssz"),
            "--listen-address", HOST,
            "--tcp-port", str(base_port), "--quic-port", str(base_port + 1),
            "--discovery-port", str(base_port + 2), "--api-port", str(base_port + 5),
            "--transport", transport, "--dev-execution",
        ]
        command += ["--in-memory"] if in_memory else ["--datadir", self.datadir]
        if keys:
            command += ["--validator-keys", keys]
        if node_key:
            command += ["--node-key", node_key]
        for bootnode in bootnodes:
            command += ["--bootnode", bootnode]
        command += list(extra)
        super().__init__(name, command, os.path.join(work, f"{name}.log"),
                         env={"RUST_LOG": os.environ.get("VERITY_LOG", "info"), "NO_COLOR": "1"})

    def identity(self):
        data = get_json(f"{self.api}/eth/v1/node/identity")
        return data and data["data"]

    def enr(self):
        identity = self.identity()
        return identity and identity["enr"]

    def peers(self):
        data = get_json(f"{self.api}/eth/v1/node/peers")
        return [] if data is None else data["data"]

    def finality(self):
        """(finalized epoch, finalized root, justified epoch), or None."""
        data = get_json(f"{self.api}/eth/v1/beacon/states/head/finality_checkpoints")
        if data is None:
            return None
        data = data["data"]
        return (int(data["finalized"]["epoch"]), data["finalized"]["root"],
                int(data["current_justified"]["epoch"]))

    def head(self):
        """(head slot, head root), or None."""
        syncing = get_json(f"{self.api}/eth/v1/node/syncing")
        root = get_json(f"{self.api}/eth/v1/beacon/blocks/head/root")
        if syncing is None or root is None:
            return None
        return int(syncing["data"]["head_slot"]), root["data"]["root"]

    def metrics(self):
        """The node's metrics: `name{labels}` to value."""
        try:
            text = get(f"{self.api}/metrics")
        except (urllib.error.URLError, OSError):
            return {}
        values = {}
        for line in text.splitlines():
            if line and not line.startswith("#"):
                name, _, value = line.rpartition(" ")
                try:
                    values[name] = float(value)
                except ValueError:
                    pass
        return values

    def log_events(self, message):
        """The fields of every log line that says `message`."""
        events = []
        for line in self.log_text().splitlines():
            line = ANSI.sub("", line)
            if f" {message} " not in line + " " and not line.rstrip().endswith(message):
                continue
            fields = dict(re.findall(r"(\w+)=(\S+)", line))
            events.append(fields)
        return events


def rpc(metrics, protocol, direction, result="ok"):
    return metrics.get(
        f'verity_rpc_total{{direction="{direction}",protocol="{protocol}",result="{result}"}}', 0)


def gossip(metrics, topic, verdict):
    return metrics.get(f'verity_gossip_messages_total{{topic="{topic}",verdict="{verdict}"}}', 0)


def make_network(directory, validators, nodes, genesis_delay, slot_ms):
    """Write a network's config, genesis state and keys with `verity testnet`."""
    done = run(
        [VERITY, "testnet", "--dir", directory, "--validators", str(validators),
         "--nodes", str(nodes), "--genesis-delay", str(genesis_delay),
         "--slot-duration-ms", str(slot_ms), "--leaves", "4096", "--slots", "65535"],
        timeout=600,
    )
    if done.returncode != 0:
        raise SystemExit("verity testnet failed")
    log(done.stdout.strip().splitlines()[-1])


class Report:
    """The results of a run: one line per stage."""

    def __init__(self):
        self.rows = []

    def add(self, stage, passed, detail):
        verdict = {True: "PASS", False: "FAIL"}.get(passed, passed)
        self.rows.append((stage, verdict, detail))
        log(f"{stage}: {verdict} - {detail}")

    def print(self, title):
        print(f"\n{title}")
        width = max(len(stage) for stage, _, _ in self.rows)
        for stage, verdict, detail in self.rows:
            print(f"  {stage.ljust(width)}  {verdict.ljust(16)}  {detail}")

    def failed(self):
        return any(verdict == "FAIL" for _, verdict, _ in self.rows)
