#!/usr/bin/env python3
# Part of the vpngate-home skill package -- see ../SKILL.md for the full playbook.
"""Wash an existing Mihomo config of OpenVPN nodes: keep only the ones that really pass
traffic, and emit a config you can import as-is.

Why this exists (verified 2026-12-14 on Windows, Mihomo v1.19.35, JP+KR pool of 16):
  * build_clash.py ranks candidates by Score + ip-api reputation but never opens a
    tunnel. harvest.py does open one -- through a real openvpn binary on a Linux box.
    Neither helps when all you have is a YAML and no openvpn binary (Windows desktop,
    phone-side, Worker-only setup, or a subscription someone else published).
  * The obvious tool does not work. `faceair/clash-speedtest` (1k+ stars, first hit for
    "clash 测速") pins metacubex/mihomo v1.19.19 in go.mod; adapter/outbound/openvpn.go
    does not exist before v1.19.28, so it cannot even parse these nodes. Verified by
    fetching that one file at each tag: v1.19.19 -> 404, v1.19.28 -> OK.
  * /proxies/{name}/delay is useless for this node type. Measured against v1.19.35:
    GET .../delay?timeout=15000 -> {"message":"Timeout"}, while pushing real traffic
    through the same proxy returns HTTP 204 in 0.41s. Any tool that treats the delay
    endpoint as ground truth marks live OpenVPN nodes dead.
  * One process per node, not one config with a switchable group. Re-pointing a select
    group at each node in a single running Mihomo produced 0/16 alive with
    "make OpenVPN handshake: context deadline exceeded" in the log; one isolated
    process per node produced 16/16. The tunnel state is reused across switches.
  * Bare dial from mainland China is expected to fail (handshake cancelled before it
    starts). That is the link, not the config -- pass --front to chain through a node
    that already reaches the internet.

And one more, for --front: pin a single node. dialer-proxy pointing at a url-test or
fallback group gave HTTP 000 for every node (the handshake is cut while the group is
still choosing); pointing at one concrete node name passed.

Pipeline: read target config -> [front self-check by /delay, pick the fastest live one,
pin it] -> for each target node spawn a private Mihomo (global mode, exactly one proxy,
dialer-proxy pinned) -> real HTTPS request through the mixed port -> keep survivors ->
write YAML atomically.

Usage:
  python3 scripts/wash_nodes.py --config vpngate-jp-kr.yaml
  python3 scripts/wash_nodes.py --config vpngate-jp-kr.yaml --front best.yaml -o washed.yaml

Output: stdout carries only the JSON summary; all diagnostics go to stderr. The output
file is written via a temp file + os.replace, and is NOT written when zero nodes survive
(never overwrite a good subscription with an empty one).
"""
import argparse
import glob
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

PROBE_URL = "https://www.gstatic.com/generate_204"
GROUP_NAME = "测试组"
OK_CODES = (200, 204)
MIHOMO_NAMES = ("mihomo", "mihomo.exe", "clash-meta", "clash-meta.exe",
                "verge-mihomo", "verge-mihomo.exe")
START_TIMEOUT = 15.0        # seconds to wait for the external controller to answer
BLOCK_START = re.compile(r"^  - name: |^  - \{")
TOP_KEY = re.compile(r"^[A-Za-z_][\w-]*:")
JSON_BLOCK = re.compile(r"^- \{")

# Node names carry country-flag emoji; a Windows console defaults to cp936 and dies on
# them while printing the summary. Force UTF-8 on both streams and never crash the run
# over a display encoding.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


# ---------------------------------------------------------------- YAML blocks
def split_proxy_blocks(text):
    """Return the raw text of every entry in the top-level `proxies:` sequence.

    Kept as raw text on purpose: an OpenVPN node carries a multi-line `ca: |` PEM
    block that must be copied byte for byte. Re-serialising through a YAML library
    would reflow it, and this repo has no YAML dependency by design.
    """
    lines = text.splitlines()
    try:
        start = next(i for i, l in enumerate(lines) if re.match(r"^proxies:\s*$", l))
    except StopIteration:
        raise SystemExit("wash_nodes: no top-level 'proxies:' section in the input")
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if TOP_KEY.match(lines[i]):
            end = i
            break
    blocks, cur = [], None
    for line in lines[start + 1:end]:
        if BLOCK_START.match(line):
            if cur is not None:
                blocks.append(cur)
            cur = [line]
        elif cur is not None:
            cur.append(line)
    if cur is not None:
        blocks.append(cur)
    out = []
    for b in blocks:
        raw = "\n".join(b).rstrip()
        body = raw.lstrip()
        if re.search(r"^\s+type:", raw, re.M) or JSON_BLOCK.match(body):
            out.append(raw)
    return out


def block_is_json(raw):
    return JSON_BLOCK.match(raw.lstrip()) is not None


def block_name(raw):
    if block_is_json(raw):
        try:
            return json.loads(raw.lstrip()[2:]).get("name", "")
        except ValueError:
            return ""
    m = re.match(r'^  - name:\s*"?([^"\n]+)"?', raw, re.M)
    return m.group(1).strip() if m else ""


def block_type(raw):
    if block_is_json(raw):
        try:
            return json.loads(raw.lstrip()[2:]).get("type", "")
        except ValueError:
            return ""
    m = re.search(r"^\s+type:\s*(\S+)", raw, re.M)
    return m.group(1) if m else ""


# ---------------------------------------------------------------- Mihomo child
def find_mihomo(explicit):
    if explicit:
        return explicit
    here = os.getcwd()

    def looks_like_core(path):
        name = os.path.basename(path).lower()
        if os.name == "nt":
            return name.endswith(".exe")
        return os.path.isfile(path) and os.access(path, os.X_OK)

    # Release archives unpack as mihomo-windows-amd64-v1.19.35.exe and friends,
    # so match the family instead of one hard-coded filename.
    for pattern in ("mihomo*", "clash-meta*", "verge-mihomo*", "clash*"):
        for cand in sorted(glob.glob(os.path.join(here, pattern))):
            if looks_like_core(cand):
                return cand
    for name in MIHOMO_NAMES:
        found = shutil.which(name)
        if found:
            return found
    raise SystemExit("wash_nodes: no Mihomo binary found -- pass --mihomo <path>")


def free_port():
    """Bind port 0 and let the OS pick, so a leftover instance can never collide."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _spawn_kwargs():
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {}


class Core(object):
    """One private Mihomo process: start, talk to its REST API, kill it."""

    def __init__(self, binary, workdir):
        self.binary = binary
        self.workdir = workdir
        self.port = free_port()
        self.mixed = free_port()
        self.secret = "wash%d" % int(time.time() * 1000 % 1000000)
        self.proc = None
        self.path = tempfile.mktemp(prefix="wash-", suffix=".yaml", dir=workdir)

    def base_config(self):
        return "\n".join([
            "mixed-port: %d" % self.mixed,
            "allow-lan: false",
            "mode: global",
            "log-level: warning",
            "ipv6: false",
            "external-controller: 127.0.0.1:%d" % self.port,
            "secret: %s" % self.secret,
            "dns:",
            "  enable: true",
            "  ipv6: false",
            "  enhanced-mode: fake-ip",
            "  fake-ip-range: 198.18.0.1/16",
            "  nameserver: [223.5.5.5, 8.8.8.8]",
            "",
        ])

    def start(self, config_text):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(config_text)
        self.proc = subprocess.Popen(
            [self.binary, "-d", self.workdir, "-f", self.path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **_spawn_kwargs())
        deadline = time.monotonic() + START_TIMEOUT
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                self.api("/version")
                return True
            except Exception:
                time.sleep(0.25)
        return False

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
        self.proc = None
        try:
            os.unlink(self.path)
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()

    def api(self, path, method="GET", body=None):
        req = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (self.port, path), method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": "Bearer " + self.secret,
                     "Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8", "replace") or "{}")

    def delay(self, name, timeout_ms):
        q = urllib.parse.quote(name, safe="")
        return self.api("/proxies/%s/delay?url=%s&timeout=%d"
                        % (q, urllib.parse.quote(PROBE_URL, safe=""), timeout_ms))

    def probe_http(self, url, timeout):
        """Push a real request through the mixed port. Returns (status, seconds)."""
        proxies = {"http": "http://127.0.0.1:%d" % self.mixed,
                   "https": "http://127.0.0.1:%d" % self.mixed}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxies))
        t0 = time.monotonic()
        try:
            with opener.open(url, timeout=timeout) as resp:
                resp.read(1)
                return resp.status, time.monotonic() - t0
        except urllib.error.HTTPError as e:
            return e.code, time.monotonic() - t0
        except Exception:
            return None, time.monotonic() - t0


# ---------------------------------------------------------------- rendering
def render_config(core, fronts, targets, rules_target):
    parts = [core.base_config(), "proxies:"]
    parts.extend(fronts)
    parts.extend(targets)
    parts.append("")
    parts.append("proxy-groups:")
    parts.append('  - name: "%s"' % GROUP_NAME)
    parts.append("    type: select")
    parts.append("    proxies:")
    for name in rules_target:
        parts.append("      - %s" % json.dumps(name, ensure_ascii=False))
    parts.append("")
    parts.append("rules:")
    parts.append("  - MATCH,%s" % GROUP_NAME)
    parts.append("")
    return "\n".join(parts)


def render_output(fronts, survived, pin, total):
    """Deliverable config: keep the chain pinned, group the survivors."""
    names = [block_name(b) for b in survived]
    out = [
        "# wash_nodes.py -- opened a real tunnel per node; every entry below passed.",
        "# front pinned to: %s   survivors: %d/%d" % (pin or "none (direct)", len(names), total),
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  nameserver:",
        "    - https://8.8.8.8/dns-query#家宽出口",
        "    - https://1.1.1.1/dns-query#家宽出口",
        "  default-nameserver:",
        "    - 223.5.5.5",
        "",
        "proxies:",
    ]
    out.extend(fronts)
    out.extend(survived)
    out.append("")
    out.append("proxy-groups:")
    out.append('  - name: "家宽出口"')
    out.append("    type: url-test")
    out.append('    url: "https://1.1.1.1/cdn-cgi/trace"')
    out.append("    expected-status: 200")
    out.append("    interval: 180")
    out.append("    tolerance: 80")
    out.append("    lazy: false")
    out.append("    proxies:")
    for n in names:
        out.append("      - %s" % json.dumps(n, ensure_ascii=False))
    out.append("")
    if fronts:
        out.append('  - name: "前置"')
        out.append("    type: select")
        out.append("    proxies:")
        front_names = [block_name(b) for b in fronts]
        if pin and pin in front_names:
            out.append("      - %s" % json.dumps(pin, ensure_ascii=False))
        for n in front_names:
            if n != pin:
                out.append("      - %s" % json.dumps(n, ensure_ascii=False))
        out.append("")
        out.append('  - name: "总出口"')
        out.append("    type: fallback")
        out.append('    url: "https://1.1.1.1/cdn-cgi/trace"')
        out.append("    expected-status: 200")
        out.append("    interval: 180")
        out.append("    lazy: false")
        out.append("    proxies:")
        out.append('      - "家宽出口"')
        out.append('      - "前置"')
        out.append("      - REJECT")
        out.append("")
    out.append('  - name: "节点选择"')
    out.append("    type: select")
    out.append("    proxies:")
    if fronts:
        out.append('      - "总出口"')
    out.append('      - "家宽出口"')
    for n in names:
        out.append("      - %s" % json.dumps(n, ensure_ascii=False))
    out.append("")
    out.append("rules:")
    out.append("  - MATCH,节点选择")
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(
        description="Wash an existing Mihomo config of OpenVPN nodes: keep the ones that "
                    "really pass traffic (one isolated Mihomo process per node, real HTTPS "
                    "probe -- never /delay), optionally chained through a pinned front.")
    ap.add_argument("--config", required=True,
                    help="target Mihomo YAML (e.g. build_clash.py output, or a published subscription)")
    ap.add_argument("--front", default=None,
                    help="front pool YAML (Mihomo proxies); the best live node gets pinned via dialer-proxy")
    ap.add_argument("--pin", default=None,
                    help="pin this front node name instead of auto-picking the fastest")
    ap.add_argument("--mihomo", default=None,
                    help="Mihomo binary path (default: mihomo/clash-meta in cwd or PATH)")
    ap.add_argument("-o", "--out", default="washed.yaml", help="output YAML (default washed.yaml)")
    ap.add_argument("-t", "--timeout", type=int, default=20, help="per-node probe timeout, seconds (default 20)")
    ap.add_argument("-c", "--concurrency", type=int, default=8, help="front self-check concurrency (default 8)")
    args = ap.parse_args()

    binary = find_mihomo(args.mihomo)
    workdir = os.path.dirname(os.path.abspath(args.config)) or os.getcwd()

    def log(msg):
        print(msg, file=sys.stderr)

    with open(args.config, encoding="utf-8") as f:
        targets = split_proxy_blocks(f.read())
    if not targets:
        log("wash_nodes: no proxy entries in %s" % args.config)
        return 1
    types = sorted({block_type(b) for b in targets})
    log("target: %d nodes %s" % (len(targets), types))
    log("mihomo: %s" % binary)

    fronts = []
    if args.front:
        with open(args.front, encoding="utf-8") as f:
            fronts = split_proxy_blocks(f.read())
        if not fronts:
            log("wash_nodes: no proxy entries in --front %s" % args.front)
            return 1
        log("front pool: %d candidates" % len(fronts))

    # --- phase 1: pick one live front by /delay (valid for vmess/vless, not for openvpn)
    pin = args.pin
    if fronts and not pin:
        log("phase 1: front self-check")
        core = Core(binary, workdir)
        try:
            cfg = render_config(core, fronts, [], [block_name(b) for b in fronts])
            if not core.start(cfg):
                log("wash_nodes: mihomo did not come up for the front self-check")
                return 1
            alive, done = [], 0
            names = [block_name(b) for b in fronts]

            def check(name):
                try:
                    return name, core.delay(name, args.timeout * 1000).get("delay", -1)
                except Exception:
                    return name, -1

            with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
                for name, delay in pool.map(check, names):
                    done += 1
                    if delay > 0:
                        alive.append((delay, name))
                    if done % 10 == 0 or done == len(names):
                        log("  checked %d/%d, alive %d" % (done, len(names), len(alive)))
        finally:
            core.stop()
        if not alive:
            log("wash_nodes: every front node failed -- OpenVPN cannot dial out. "
                "Swap in a working front subscription.")
            return 1
        alive.sort()
        pin = alive[0][1]
        log("  picked %d/%d live, pinned: %s (%dms)" % (len(alive), len(fronts), pin, alive[0][0]))

    # --- phase 2: one isolated process per node, real HTTPS through the mixed port
    log("phase 2: one process per node, real HTTPS probe (not /delay)")
    chained = []
    for raw in targets:
        if pin and "dialer-proxy:" not in raw:
            raw = raw + '\n    dialer-proxy: %s' % json.dumps(pin, ensure_ascii=False)
        chained.append(raw)

    survived, report = [], []
    for idx, raw in enumerate(chained):
        name = block_name(raw)
        core = Core(binary, workdir)
        try:
            cfg = render_config(core, fronts, [raw], [name])
            if not core.start(cfg):
                report.append({"name": name, "alive": False, "error": "mihomo start failed"})
                log("  %d/%d %s -> start failed" % (idx + 1, len(chained), name))
                continue
            status, secs = core.probe_http(PROBE_URL, args.timeout)
        finally:
            core.stop()
        ok = status in OK_CODES
        report.append({"name": name, "alive": ok, "status": status,
                       "elapsed_ms": int(round(secs * 1000)) if ok else None})
        log("  %d/%d %s -> %s" % (idx + 1, len(chained), name,
                                  ("%d in %dms" % (status, secs * 1000)) if ok else "dead"))
        if ok:
            survived.append((secs, raw))

    survived.sort(key=lambda x: x[0])
    summary = {
        "config": args.config,
        "front": args.front,
        "pinned_front": pin,
        "total": len(chained),
        "alive": len(survived),
        "nodes": sorted(
            [dict(item) for item in report],
            key=lambda r: (not r["alive"], r["elapsed_ms"] or 0)),
    }

    if not survived:
        summary["out"] = None
        summary["written"] = False
        log("wash_nodes: 0/%d survived -- output NOT written (refusing to overwrite with "
            "an empty config)" % len(chained))
        print(json.dumps(summary, ensure_ascii=False))
        return 1

    text = render_output(fronts, [raw for _, raw in survived], pin, len(chained))
    tmp = args.out + ".tmp.%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, args.out)
    summary["out"] = args.out
    summary["written"] = True
    log("wash_nodes: %d/%d survived -> %s" % (len(survived), len(chained), args.out))
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
