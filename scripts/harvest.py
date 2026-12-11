#!/usr/bin/env python3
"""harvest.py -- harvest-based pool builder for a VPN Gate home-broadband
gateway. Part of the vpngate-home skill package -- see ../SKILL.md.

Runs ON the gateway box (an overseas Linux VPS/container with root).
Every run rebuilds the gateway's Mihomo config from live-tested nodes:

  1. fetch the full VPN Gate list; take ALL nodes of --country whose
     hostname does NOT start with "public-vpn" (the public-vpn segment is
     a shared university relay: thousands of users per IP, heavily flagged
     by risk databases -- backup tier only, never the preferred pool)
  2. connection-test every candidate with the real openvpn binary
     (--concurrency parallel, --test-timeout each) and ip-api check them
     (proxy/hosting flags, via build_clash.ip_check)
  3. admit only: tested-alive AND hosting=false. proxy=false ranks first,
     then proxy=true; ties broken by accumulated alive_count (state file)
     then VPN Gate Score -- the pool is *grown*, not re-picked from scratch
  4. build the full gateway config: preferred tier (harvested nodes) +
     backup tier (the standard build_clash product's public-vpn nodes and
     hosting-flagged spares) in three groups -- "preferred" url-test,
     "backup" url-test, "auto" fallback (preferred first, backup only when
     the whole preferred tier is down) -- plus a manual select group
  5. two Shadowsocks listeners: the auto-pool entry (routes via the
     fallback group) and the pinned entry (see below)
  6. validate with `mihomo -t`; only then swap the config in and restart
     the service; any failure keeps the previous config (rollback)

Pinned entry (fail-closed): one node is pinned in the state file. The
pinned listener's `proxy` field points directly at that single node name
(no group in between), so if the node dies the entry refuses traffic
instead of silently moving to another IP. The pin changes ONLY when the
pinned node is judged dead (connection-test failure, delisting, or
failing the production-path check); every change is logged as a
`PINNED SWITCH: old -> new, reason: ...` line. Ranking changes alone
never move the pin.

"Dead" is judged on the production path too: a node can pass the
reference-openvpn test yet fail under Mihomo's own OpenVPN stack, so pin
candidates are verified through a throwaway Mihomo instance (the exit IP
seen through the tunnel must be the node's own IP) before pinning.

Passwords: the two listener passwords live in <dir>/sspass.txt and
<dir>/sspass-pinned.txt (mode 0600). If a file is missing, a random
password is generated, saved, and printed ONCE (stdout + log). Pass
--ss-password / --pin-password to set them explicitly instead.

Requirements on the box: python3, the `openvpn` binary, and a Mihomo
binary >= 1.19.34 (older kernels do not know the openvpn outbound type).
build_clash.py must sit next to this script (it is imported as a module
and also run as a subprocess for the backup tier).

Typical cron (every 30 minutes, flock against overlap):

  */30 * * * * flock -n /run/vpngate-harvest.lock /usr/bin/python3 \
    /opt/vpngate-gw/harvest.py --dir /opt/vpngate-gw \
    --mihomo /opt/vpngate-gw/mihomo --service vpngate-gw \
    --public-host <gateway public IP or domain> >> /opt/vpngate-gw/harvest.log 2>&1
"""
import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
import build_clash as bc

# ---- filled in by main() from CLI args ----
DIR = None
STATE_PATH = LOG_PATH = CONFIG = NEWCFG = None
STD_POOL = MIHOMO = SERVICE = None
COUNTRY = "JP"
TOP_N = 8
CONCURRENCY = 4
TEST_TIMEOUT = 25
SS_PORT = 443
PIN_PORT = 2053
PUBLIC_HOST = "YOUR_SERVER_ADDRESS"
NO_RESTART = False


def log(msg):
    line = "[%s] %s" % (time.strftime("%F %T"), msg)
    print(line, flush=True)
    if LOG_PATH:
        with open(LOG_PATH, "a") as f:
            f.write(line + "\n")


# ---------------- OpenVPN liveness test (reference client) ----------------

# Node configs come from VPN Gate's volunteer-submitted public list, i.e.
# untrusted input, and this script typically runs as root from cron.
# A config carrying `script-security 2` + an `up` directive would execute
# arbitrary commands on the gateway during the liveness test. Strip every
# directive that can run code, touch the host (routes/DNS/files/process),
# or read local files before the config reaches the openvpn binary, and
# force --script-security 0 on the command line as a second belt.
# Inline blocks (<ca>, <cert>, <key>, <tls-auth>, ...) are kept verbatim;
# VPN Gate configs always inline their key material.
_DANGEROUS_DIRECTIVES = frozenset("""
    script-security up down route-up route-pre-down ipchange learn-address
    plugin management client-connect client-disconnect auth-user-pass-verify
    tls-verify log log-append status writepid daemon user group chroot cd
    config ifconfig-up ifconfig-down route route-gateway redirect-gateway
    dhcp-option register-dns block-outside-dns service setenv setenv-safe
    auth-user-pass askpass ca cert key pkcs12 secret tls-auth tls-crypt
    crl-verify extra-certs dh
""".split())


def sanitize_ovpn_config(cfg_text):
    out, in_block = [], False
    for line in cfg_text.splitlines():
        s = line.strip()
        if in_block:
            out.append(line)
            if s.startswith("</"):
                in_block = False
            continue
        if s.startswith("<") and not s.startswith("</"):
            in_block = True
            out.append(line)
            continue
        if not s or s.startswith(("#", ";")):
            out.append(line)
            continue
        directive = s.split(None, 1)[0].lstrip("-").lower()
        if directive in _DANGEROUS_DIRECTIVES or \
                directive.startswith("management-"):
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def test_ovpn_config(cfg_text, timeout):
    """Alive = "Initialization Sequence Completed" appears within timeout.
    Dead reasons: AUTH_FAILED / timeout / exit:<error line>.
    --route-nopull is deliberate: a test tunnel must never touch the
    gateway host's routing table (tests run concurrently on the box)."""
    d = tempfile.mkdtemp(prefix="ovpntest-")
    try:
        cfg = os.path.join(d, "node.ovpn")
        pwf = os.path.join(d, "pass.txt")
        with open(cfg, "w") as f:
            f.write(sanitize_ovpn_config(cfg_text))
        with open(pwf, "w") as f:
            f.write("vpn\nvpn\n")  # VPN Gate's public credentials
        proc = subprocess.Popen(
            ["openvpn", "--config", cfg, "--auth-user-pass", pwf,
             "--auth-retry", "nointeract", "--route-nopull",
             "--script-security", "0", "--verb", "3"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace")
        lines = []

        def drain():
            try:
                for line in proc.stdout:
                    lines.append(line)
            except Exception:
                pass

        threading.Thread(target=drain, daemon=True).start()
        verdict = None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            blob = "".join(lines)
            if "Initialization Sequence Completed" in blob:
                verdict = (True, "ok")
                break
            if "AUTH_FAILED" in blob:
                verdict = (False, "AUTH_FAILED")
                break
            if proc.poll() is not None:
                break
            time.sleep(0.4)
        if verdict is None:
            blob = "".join(lines)
            if "Initialization Sequence Completed" in blob:
                verdict = (True, "ok")
            elif "AUTH_FAILED" in blob:
                verdict = (False, "AUTH_FAILED")
            elif proc.poll() is not None:
                err = ""
                for l in lines:
                    if any(k in l for k in ("ERROR", "Error", "Cannot",
                                            "failed", "TLS handshake")):
                        err = l.strip()
                verdict = (False, "exit: %s" % (err[:140] or "exited-no-init"))
            else:
                verdict = (False, "timeout")
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        return verdict
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_row(row, timeout):
    cfg = base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode(
        "utf-8", errors="replace")
    return test_ovpn_config(cfg, timeout)


# ---------------- config building blocks ----------------

def node_name(r):
    # Shared rule with build_clash: cleaned hostname + hash suffix, so
    # truncation can never make two nodes share a name.
    return bc.node_name(COUNTRY, r)


def proxy_block(name, r):
    try:
        o = bc.parse_ovpn(r["OpenVPN_ConfigData_Base64"])
    except Exception:
        return None
    if not o["server"] or not o["ca"]:
        return None
    if not all(bc.safe_token(o[k]) for k in ("server", "cipher", "auth")):
        return None
    p = []
    p.append("  - name: \"%s\"" % name)
    p.append("    type: openvpn")
    p.append("    server: %s" % o["server"])
    p.append("    port: %d" % o["port"])
    p.append("    proto: %s" % o["proto"])
    p.append("    udp: %s" % ("true" if o["proto"] == "udp" else "false"))
    p.append("    username: \"vpn\"")
    p.append("    password: \"vpn\"")
    p.append("    cipher: %s" % o["cipher"])
    # Only the node's own declared cipher: Mihomo 1.19.34 uses the
    # first data-ciphers entry, so listing GCM ahead of a CBC node's
    # cipher handshakes fine but blackholes all data traffic
    # (verified 2026-12-10: GCM-first = dial timeout, CBC = works).
    p.append("    data-ciphers: [%s]" % o["cipher"])
    p.append("    data-ciphers-fallback: %s" % o["cipher"])
    p.append("    auth: %s" % o["auth"])
    p.append("    comp-lzo: \"no\"")
    p.append("    ca: |")
    p.append(bc.yq(o["ca"], 6))
    if o["cert"]:
        p.append("    cert: |")
        p.append(bc.yq(o["cert"], 6))
    if o["key"]:
        p.append("    key: |")
        p.append(bc.yq(o["key"], 6))
    return "\n".join(p)


def extract_blocks(pool_text):
    """Split a build_clash-style YAML into (name, block) proxy entries."""
    head = pool_text.partition("\nproxy-groups:")[0]
    if "\nproxies:\n" not in head:
        return []
    seg = head.split("\nproxies:\n", 1)[1]
    blocks, cur = [], None
    for line in seg.splitlines():
        if line.startswith("  - name: \""):
            if cur:
                blocks.append(cur)
            cur = [line]
        elif cur is not None:
            cur.append(line)
    if cur:
        blocks.append(cur)
    out = []
    for b in blocks:
        name = b[0].split("\"")[1]
        out.append((name, "\n".join(b).rstrip()))
    return out


def urltest_group(name, members, indent_list=True):
    lines = ["  - name: \"%s\"" % name,
             "    type: url-test",
             "    url: \"https://1.1.1.1/cdn-cgi/trace\"",
             "    expected-status: 200",
             "    interval: 180",
             "    tolerance: 80",
             "    lazy: false",
             "    proxies:"]
    lines += ["      - \"%s\"" % m for m in members]
    return "\n".join(lines)


def build_gateway_config(pref_blocks, backup_blocks, pref_names,
                         backup_names, pin_name, ss_pw, pin_pw):
    all_names = pref_names + backup_names
    groups = []
    groups.append(urltest_group("优选", pref_names))
    if backup_names:
        groups.append(urltest_group("备胎组", backup_names))
    fb = ["  - name: \"自动切换\"",
          "    type: fallback",
          "    url: \"https://1.1.1.1/cdn-cgi/trace\"",
             "    expected-status: 200",
          "    interval: 180",
          "    lazy: false",
          "    proxies:",
          "      - \"优选\""]
    if backup_names:
        fb.append("      - \"备胎组\"")
    # REJECT tail: all-dead must reject, not hard-dial first member
    # (mihomo fallback returns proxies[0] when none alive)
    fb.append("      - REJECT")
    groups.append("\n".join(fb))
    if pin_name:
        # Pinned fallback with REJECT tail: truly fail-closed (only the
        # pinned node, never jumps IP, dead = reject not hard-dial),
        # and the 180s IP-literal health check
        # forces Mihomo to redial after its OpenVPN outbound is dropped
        # by the peer (EOF ~1min in, issue #1) instead of staying dead
        # until the next harvest round.
        groups.append("\n".join(
            ["  - name: \"钉死\"",
             "    type: fallback",
             "    url: \"https://1.1.1.1/cdn-cgi/trace\"",
             "    expected-status: 200",
             "    interval: 180",
             "    lazy: false",
             "    proxies:",
             "      - \"%s\"" % pin_name,
             "      - REJECT"]))
    sel = ["  - name: \"节点选择\"",
           "    type: select",
           "    proxies:",
           "      - \"自动切换\""]
    sel += ["      - \"%s\"" % n for n in all_names]
    groups.append("\n".join(sel))

    listeners = (
        "listeners:\n"
        "  - name: gw-ss\n"
        "    type: shadowsocks\n"
        "    port: %d\n"
        "    cipher: chacha20-ietf-poly1305\n"
        "    password: \"%s\"\n"
        "    udp: false\n"
        "    proxy: \"自动切换\"\n"
        "  - name: pinned-ss\n"
        "    type: shadowsocks\n"
        "    port: %d\n"
        "    cipher: chacha20-ietf-poly1305\n"
        "    password: \"%s\"\n"
        "    udp: false\n"
        "    proxy: \"钉死\"\n" % (SS_PORT, ss_pw, PIN_PORT, pin_pw))

    return ("mixed-port: 7890\nallow-lan: false\nmode: rule\n"
            "log-level: info\nipv6: false\n" + GW_DNS + "\nproxies:\n"
            + "\n".join(pref_blocks + backup_blocks)
            + "\n\nproxy-groups:\n" + "\n".join(groups)
            + "\n\nrules:\n  - MATCH,节点选择\n\n" + listeners)


# ---------------- state & passwords ----------------

def load_state():
    try:
        with open(STATE_PATH) as f:
            return json.load(f)
    except Exception:
        return {"nodes": {}, "pinned": None}


def save_state(state):
    tmp = "%s.tmp.%d" % (STATE_PATH, os.getpid())
    with open(tmp, "w") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE_PATH)


def _write_password(path, pw):
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        f.write(pw + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def get_password(path, explicit, label):
    """Explicit CLI value wins; then the saved file; else generate a
    random one, save it 0600, and print it ONCE. The whole read-or-
    generate runs under an flock on path+'.lock' so two concurrent
    harvests cannot each generate a password and overwrite each other
    (clients would keep the loser's password and fail auth)."""
    import fcntl
    with open(path + ".lock", "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if explicit:
            _write_password(path, explicit)
            return explicit
        try:
            with open(path) as f:
                pw = f.read().strip()
            if pw:
                return pw
        except Exception:
            pass
        pw = secrets.token_urlsafe(18)
        _write_password(path, pw)
        log("NEW %s PASSWORD (printed once, also saved in %s): %s"
            % (label, path, pw))
        return pw


def ss_link(name, pw, port):
    import base64 as b64
    raw = ("chacha20-ietf-poly1305:%s" % pw).encode()
    enc = b64.urlsafe_b64encode(raw).decode().rstrip("=")
    from urllib.parse import quote
    return "ss://%s@%s:%d#%s" % (enc, PUBLIC_HOST, port, quote(name))


GW_DNS = 'dns:\n  enable: true\n  listen: 127.0.0.1:1053\n  ipv6: false\n  enhanced-mode: redir-host\n  nameserver:\n    - https://8.8.8.8/dns-query#自动切换\n    - https://1.1.1.1/dns-query#自动切换\n  proxy-server-nameserver:\n    - 223.5.5.5\n    - 8.8.8.8\n  default-nameserver:\n    - 223.5.5.5\n'

CL_DNS = 'dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n  nameserver:\n    - https://8.8.8.8/dns-query#节点选择\n    - https://1.1.1.1/dns-query#节点选择\n  default-nameserver:\n    - 223.5.5.5\n'


def write_client_files(ss_pw, pin_pw):
    auto = """mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
""" + CL_DNS + """proxies:
  - name: "%s家宽网关"
    type: ss
    server: %s
    port: %d
    cipher: chacha20-ietf-poly1305
    password: "%s"
    udp: true
proxy-groups:
  - name: "节点选择"
    type: select
    proxies: ["%s家宽网关", DIRECT]
rules:
  - MATCH,节点选择
""" % (COUNTRY, PUBLIC_HOST, SS_PORT, ss_pw, COUNTRY)
    with open(os.path.join(DIR, "client.yaml"), "w") as f:
        f.write(auto)
    pinned = auto.replace("%s家宽网关" % COUNTRY, "%s家宽钉死" % COUNTRY)
    pinned = pinned.replace("port: %d" % SS_PORT, "port: %d" % PIN_PORT)
    pinned = pinned.replace('password: "%s"' % ss_pw,
                            'password: "%s"' % pin_pw)
    with open(os.path.join(DIR, "client-pinned.yaml"), "w") as f:
        f.write(pinned)
    if PUBLIC_HOST == "YOUR_SERVER_ADDRESS":
        log("WARN: --public-host not set; client files carry the "
            "YOUR_SERVER_ADDRESS placeholder -- set it before handing "
            "the client files/links to the user")


# ---------------- production-path check (for pin candidates) ----------------

def _exit_ok(ip):
    """True if ip is a non-hosting exit in the target country."""
    try:
        import urllib.request
        req = urllib.request.Request(
            "http://ip-api.com/json/%s?fields=status,countryCode,hosting" % ip)
        with urllib.request.urlopen(req, timeout=10) as resp:
            d = json.loads(resp.read().decode("utf-8", errors="replace"))
        return (d.get("status") == "success"
                and d.get("countryCode") == COUNTRY
                and not d.get("hosting"))
    except Exception:
        return False


def mihomo_path_test(r):
    """Verify a node carries traffic through Mihomo's own OpenVPN stack
    (the production path), via a throwaway Mihomo instance on loopback.
    Pass if the exit IP seen through the tunnel is the node's own IP,
    or (issue #1) a different residential IP in the target country:
    some volunteers' egress differs from the listed IP (same ISP,
    hosting=false) and strict equality false-kills good nodes.
    The instance is killed via its Popen handle -- never by name."""
    block = proxy_block(node_name(r), r)
    if not block:
        return False
    # OS-assigned free port: a fixed 18000+pid%400 window collides with
    # leftover test instances / parallel harvests and fails silently.
    import socket
    with socket.socket() as _s:
        _s.bind(("127.0.0.1", 0))
        port = _s.getsockname()[1]
    d = tempfile.mkdtemp(prefix="gwtest-")
    cfg = os.path.join(d, "c.yaml")
    text = ("mixed-port: %d\nallow-lan: false\nmode: rule\n"
            "log-level: warning\nipv6: false\n\nproxies:\n%s\n\n"
            "proxy-groups:\n  - name: g\n    type: select\n"
            "    proxies: [\"%s\"]\nrules:\n  - MATCH,g\n"
            % (port, block, node_name(r)))
    with open(cfg, "w") as f:
        f.write(text)
    proc = subprocess.Popen([MIHOMO, "-d", d, "-f", cfg],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        for _ in range(2):
            try:
                # HTTPS on purpose: the request travels through the
                # candidate node itself, and a plain-HTTP echo service
                # could be spoofed by that node to fake its exit IP.
                out = subprocess.run(
                    ["curl", "-s", "--max-time", "25", "-x",
                     "http://127.0.0.1:%d" % port,
                     "https://api.ipify.org"],
                    capture_output=True, text=True, timeout=30)
                seen = out.stdout.strip()
                if seen == r["IP"]:
                    return True
                if seen:
                    return _exit_ok(seen)
            except Exception:
                pass
            time.sleep(2)
        return False
    finally:
        try:
            proc.kill()
        except Exception:
            pass
        shutil.rmtree(d, ignore_errors=True)


# ---------------- activation with rollback ----------------


def _systemctl_restart():
    """Restart with a hard timeout: a wedged systemd must not hang the
    cron harvest forever (the next run would pile up behind it)."""
    try:
        subprocess.run(["systemctl", "restart", SERVICE], timeout=30)
    except Exception as e:
        log("WARN: systemctl restart failed/timed out: %s" % e)

def activate():
    r = subprocess.run([MIHOMO, "-t", "-d", DIR, "-f", NEWCFG],
                       capture_output=True, text=True)
    if r.returncode != 0:
        log("FAIL: mihomo -t rejected new config; keeping old config. %s"
            % (r.stdout + r.stderr).strip()[:300])
        return False
    if os.path.exists(CONFIG):
        shutil.copy2(CONFIG, CONFIG + ".bak")
    os.replace(NEWCFG, CONFIG)
    if NO_RESTART:
        log("OK: config validated and swapped (restart skipped by "
            "--no-restart; restart your supervisor yourself)")
        return True
    _systemctl_restart()
    time.sleep(3)
    try:
        active = subprocess.run(["systemctl", "is-active", "--quiet",
                                 SERVICE], timeout=30).returncode == 0
    except Exception:
        active = False
    if active:
        log("OK: config refreshed, service active")
        return True
    log("FAIL: service not active after restart; rolling back")
    if os.path.exists(CONFIG + ".bak"):
        shutil.copy2(CONFIG + ".bak", CONFIG)
        _systemctl_restart()
    return False


# ---------------- main harvest ----------------

def run(args):
    log("harvest start (country=%s)" % COUNTRY)
    state = load_state()
    nodes_state = state.setdefault("nodes", {})

    raw = bc.fetch_csv_text(None)
    rows = bc.parse_rows(raw, COUNTRY)
    cand = [x for x in rows
            if not x[3]["HostName"].startswith("public-vpn")]
    cand_rows = {x[3]["IP"]: x for x in cand}
    log("candidates: %d %s non-public nodes (of %d total)"
        % (len(cand), COUNTRY, len(rows)))
    if not cand:
        log("ERROR: no candidates; keeping previous config")
        save_state(state)
        return 1

    verdicts, degraded, _ = bc.ip_check([r["IP"] for (_, _, _, r) in cand])
    if degraded:
        log("WARN: ip_check degraded (some verdicts unknown)")

    def _test(item):
        (_, _, _, r) = item
        try:
            return r["IP"], test_row(r, TEST_TIMEOUT)
        except Exception as e:
            return r["IP"], (False, "exception: %s" % e)

    results = {}
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        for ip, verdict in ex.map(_test, cand):
            results[ip] = verdict

    now = time.time()
    alive_ips = []
    dead_reasons = {}
    for (_, _, _, r) in cand:
        ip = r["IP"]
        alive, reason = results[ip]
        ent = nodes_state.setdefault(
            ip, {"hostname": r["HostName"], "first_seen": now,
                 "last_seen": now, "last_alive": None, "alive_count": 0,
                 "last_result": ""})
        ent["hostname"] = r["HostName"]
        ent["last_seen"] = now
        ent["last_result"] = "alive" if alive else "dead:" + reason
        if alive:
            ent["last_alive"] = now
            ent["alive_count"] = int(ent.get("alive_count", 0)) + 1
            alive_ips.append(ip)
        else:
            key = reason.split(":")[0]
            dead_reasons[key] = dead_reasons.get(key, 0) + 1
    log("tested alive: %d/%d; dead reasons: %s"
        % (len(alive_ips), len(cand),
           json.dumps(dead_reasons, ensure_ascii=False)))

    def _admit_key(item):
        (_, _, _, r) = item
        v = verdicts.get(r["IP"])
        tier = 0 if (v and not v["proxy"]) else 1
        return (tier,
                -int(nodes_state.get(r["IP"], {}).get("alive_count", 0)),
                -item[0])

    admitted = [x for x in cand
                if results[x[3]["IP"]][0]
                and verdicts.get(x[3]["IP"])
                and not verdicts[x[3]["IP"]]["hosting"]]
    admitted.sort(key=_admit_key)
    ip_pass = sum(1 for x in cand
                  if verdicts.get(x[3]["IP"])
                  and not verdicts[x[3]["IP"]]["hosting"])
    log("ip-pass (hosting=false): %d; admitted (alive+pass): %d"
        % (ip_pass, len(admitted)))

    # --- pinned target: switch ONLY when dead/delisted ---
    pinned = state.get("pinned")
    switch_reason = None
    if pinned:
        pip = pinned["ip"]
        if pip not in cand_rows:
            switch_reason = "delisted"
        elif not results[pip][0]:
            switch_reason = results[pip][1]
    else:
        switch_reason = "initial"

    pin_cands, seen_ips = [], set()
    if pinned and switch_reason is None:
        pin_cands.append(cand_rows[pinned["ip"]])
        seen_ips.add(pinned["ip"])
    for x in admitted:
        if x[3]["IP"] not in seen_ips:
            pin_cands.append(x)
            seen_ips.add(x[3]["IP"])
    for x in sorted((x for x in cand if results[x[3]["IP"]][0]),
                    key=_admit_key):
        if x[3]["IP"] not in seen_ips:
            pin_cands.append(x)
            seen_ips.add(x[3]["IP"])
    if not pin_cands:
        log("ERROR: zero alive candidates; keeping previous config")
        save_state(state)
        return 1

    chosen_pin = None
    for item in pin_cands[:4]:
        ok_gw = mihomo_path_test(item[3])
        log("pin gw-path test %s (%s): %s"
            % (item[3]["HostName"], item[3]["IP"],
               "PASS" if ok_gw else "FAIL"))
        if ok_gw:
            chosen_pin = item
            break
    if chosen_pin is None:
        chosen_pin = pin_cands[0]
        log("WARN: no candidate passed the gw-path test; using first "
            "pin candidate unverified")
    if pinned and switch_reason is None \
            and chosen_pin[3]["IP"] == pinned["ip"]:
        pin_row = chosen_pin
        log("pinned kept: %s (%s, alive_count=%d)"
            % (pinned["ip"], pinned["hostname"],
               int(nodes_state.get(pinned["ip"], {}).get("alive_count", 0))))
    else:
        if switch_reason is None:
            switch_reason = "gw-path-failed"
        old_ip = pinned["ip"] if pinned else "none"
        cr = chosen_pin[3]
        pinned = {"ip": cr["IP"], "hostname": cr["HostName"],
                  "name": node_name(cr), "since": now}
        state["pinned"] = pinned
        log("PINNED SWITCH: %s -> %s, reason: %s"
            % (old_ip, cr["IP"], switch_reason))
        pin_row = chosen_pin

    # --- preferred pool: top TOP_N admitted, pin guaranteed a slot ---
    preferred = admitted[:TOP_N]
    pref_ips = {x[3]["IP"] for x in preferred}
    if pin_row is not None and pin_row[3]["IP"] not in pref_ips:
        preferred.append(pin_row)
        log("pinned node appended to preferred proxies (slot guarantee)")

    blocks, pool_names = [], []
    for item in preferred:
        r = item[3]
        b = proxy_block(node_name(r), r)
        if b:
            blocks.append(b)
            pool_names.append(node_name(r))
    if not blocks:
        log("ERROR: preferred pool rendered empty; keeping previous config")
        save_state(state)
        return 1

    # --- backup tier: standard product's public-vpn nodes + spares ---
    r = subprocess.run([sys.executable,
                        os.path.join(SCRIPT_DIR, "build_clash.py"),
                        "--country", COUNTRY, "--out", STD_POOL],
                       capture_output=True, text=True)
    if r.returncode != 0:
        log("FAIL: build_clash.py failed; keeping old config. %s"
            % (r.stderr or "")[:300])
        save_state(state)
        return 1
    std_text = open(STD_POOL, encoding="utf-8").read()
    backup = [(n, b) for (n, b) in extract_blocks(std_text)
              if "public-vpn" in n or "备胎" in n]
    backup_names = [n for (n, _) in backup]
    backup_blocks = [b for (_, b) in backup]

    # --- passwords, config, client files ---
    ss_pw = get_password(os.path.join(DIR, "sspass.txt"),
                         args.ss_password, "gateway")
    pin_pw = get_password(os.path.join(DIR, "sspass-pinned.txt"),
                          args.pin_password, "pinned")
    text = build_gateway_config(blocks, backup_blocks, pool_names,
                                backup_names, pinned["name"],
                                ss_pw, pin_pw)
    with open(NEWCFG, "w", encoding="utf-8") as f:
        f.write(text)
    write_client_files(ss_pw, pin_pw)
    log("client entry (auto pool): %s"
        % ss_link("%s家宽网关" % COUNTRY, ss_pw, SS_PORT))
    log("client entry (pinned):    %s"
        % ss_link("%s家宽钉死" % COUNTRY, pin_pw, PIN_PORT))

    ok = activate()
    save_state(state)
    log("pool: %s" % ", ".join(pool_names))
    log("harvest done: candidates=%d alive=%d ip_pass=%d admitted=%d "
        "pool=%d pinned=%s activated=%s"
        % (len(cand), len(alive_ips), ip_pass, len(admitted),
           len(pool_names), pinned["ip"], ok))
    return 0 if ok else 1


def main():
    global DIR, STATE_PATH, LOG_PATH, CONFIG, NEWCFG, STD_POOL
    global MIHOMO, SERVICE, COUNTRY, TOP_N, CONCURRENCY, TEST_TIMEOUT
    global SS_PORT, PIN_PORT, PUBLIC_HOST, NO_RESTART
    ap = argparse.ArgumentParser(
        description="Harvest-tested VPN Gate pool builder for a Mihomo "
                    "gateway (see ../SKILL.md).")
    ap.add_argument("--dir", default=os.environ.get(
        "VPNGATE_GW_DIR", os.path.join(os.getcwd(), "vpngate-gw")),
        help="gateway working dir (config, state, logs, passwords) "
             "(default: $VPNGATE_GW_DIR or ./vpngate-gw)")
    ap.add_argument("--country", default="JP",
                    help="country code (default: JP)")
    ap.add_argument("--mihomo", default="mihomo",
                    help="path to the Mihomo binary, >= 1.19.34 "
                         "(default: mihomo on PATH)")
    ap.add_argument("--service", default="vpngate-gw",
                    help="systemd unit restarted after a config swap "
                         "(default: vpngate-gw)")
    ap.add_argument("--no-restart", action="store_true",
                    help="validate and swap the config but do not restart "
                         "anything (non-systemd setups)")
    ap.add_argument("--ss-port", type=int, default=443,
                    help="auto-pool Shadowsocks listener port (default: 443)")
    ap.add_argument("--pin-port", type=int, default=2053,
                    help="pinned-entry listener port (default: 2053)")
    ap.add_argument("--ss-password", default=None,
                    help="auto-pool listener password (default: read "
                         "<dir>/sspass.txt, else generate + print once)")
    ap.add_argument("--pin-password", default=None,
                    help="pinned listener password (default: read "
                         "<dir>/sspass-pinned.txt, else generate + print once)")
    ap.add_argument("--public-host", default="YOUR_SERVER_ADDRESS",
                    help="gateway public IP/domain written into the client "
                         "files and ss:// links")
    ap.add_argument("--top-n", type=int, default=8,
                    help="preferred pool size (default: 8)")
    ap.add_argument("--concurrency", type=int, default=4,
                    help="parallel OpenVPN tests (default: 4)")
    ap.add_argument("--test-timeout", type=int, default=25,
                    help="per-node OpenVPN test timeout, seconds (default: 25)")
    args = ap.parse_args()

    DIR = os.path.abspath(args.dir)
    os.makedirs(DIR, exist_ok=True)
    STATE_PATH = os.path.join(DIR, "harvest_state.json")
    LOG_PATH = os.path.join(DIR, "harvest.log")
    CONFIG = os.path.join(DIR, "config.yaml")
    NEWCFG = os.path.join(DIR, "config.new.yaml")
    STD_POOL = os.path.join(DIR, "pool.std.yaml")
    MIHOMO = args.mihomo
    SERVICE = args.service
    COUNTRY = args.country.upper()
    TOP_N = args.top_n
    CONCURRENCY = args.concurrency
    TEST_TIMEOUT = args.test_timeout
    SS_PORT = args.ss_port
    PIN_PORT = args.pin_port
    PUBLIC_HOST = args.public_host
    NO_RESTART = args.no_restart

    if not shutil.which("openvpn") and not os.path.exists("/usr/sbin/openvpn"):
        log("ERROR: openvpn binary not found on this box; install it first")
        return 1
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
