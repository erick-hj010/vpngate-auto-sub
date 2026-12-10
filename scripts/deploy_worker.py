#!/usr/bin/env python3
"""deploy_worker.py — 形态四（Worker 前置）的部署脚本。

把 templates/worker-front.js 推到使用者自己的 Cloudflare 免费账号，
可选绑一个自有域名，最后打印客户端要用的 FRONT 节点配置片段。

用法：
  CF_API_TOKEN=<令牌> CF_ACCOUNT_ID=<账号ID> \
  python3 scripts/deploy_worker.py [--domain front.example.com] [--name vpngate-front]

令牌在 Cloudflare 控制台 My Profile → API Tokens 用
「Edit Cloudflare Workers」模板创建即可。账号 ID 在控制台首页右侧。
只依赖 python3 标准库。
"""
import argparse
import json
import os
import sys
import urllib.request
import uuid as uuidlib

API = "https://api.cloudflare.com/client/v4"
PLACEHOLDER = "REPLACE-WITH-YOUR-OWN-UUID"


def call(token, method, path, body=None, ctype="application/json"):
    data = None
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = ctype
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return json.loads(e.read().decode())


def upload_script(token, account, name, code_text):
    boundary = "----vpngate" + uuidlib.uuid4().hex[:16]
    meta = json.dumps({"main_module": "worker.js", "compatibility_date": "2025-01-01"})
    parts = []
    parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
                 f"Content-Type: application/json\r\n\r\n{meta}\r\n")
    parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"worker.js\"; "
                 f"filename=\"worker.js\"\r\nContent-Type: application/javascript+module\r\n\r\n")
    body = "".join(parts).encode() + code_text.encode() + f"\r\n--{boundary}--\r\n".encode()
    return call(token, "PUT", f"/accounts/{account}/workers/scripts/{name}",
                body=body, ctype=f"multipart/form-data; boundary={boundary}")


def bind_domain(token, account, name, domain):
    zone_name = ".".join(domain.split(".")[-2:])
    z = call(token, "GET", f"/zones?name={zone_name}")
    if not z.get("success") or not z.get("result"):
        return f"找不到域名 {zone_name} 的 zone（域名要先托管在本账号下）"
    zone_id = z["result"][0]["id"]
    lst = call(token, "GET", f"/accounts/{account}/workers/domains")
    payload = {"hostname": domain, "service": name,
               "environment": "production", "zone_id": zone_id}
    for d in (lst.get("result") or []):
        if d.get("hostname") == domain:
            r = call(token, "PUT", f"/accounts/{account}/workers/domains/{d['id']}", payload)
            return "已改绑到本 Worker" if r.get("success") else str(r.get("errors"))
    r = call(token, "POST", f"/accounts/{account}/workers/domains", payload)
    return "绑定成功" if r.get("success") else str(r.get("errors"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="vpngate-front")
    ap.add_argument("--domain", default="", help="自有域名，如 front.example.com（强烈建议绑，见 SKILL.md 形态四）")
    ap.add_argument("--uuid", default="", help="不给则自动生成一个新的")
    ap.add_argument("--code", default="", help="worker 代码路径，默认 templates/worker-front.js")
    args = ap.parse_args()

    token = os.environ.get("CF_API_TOKEN", "")
    account = os.environ.get("CF_ACCOUNT_ID", "")
    if not token or not account:
        print("缺 CF_API_TOKEN 或 CF_ACCOUNT_ID 环境变量", file=sys.stderr)
        return 1

    code_path = args.code or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "templates", "worker-front.js")
    code = open(code_path, encoding="utf-8").read()

    my_uuid = args.uuid or str(uuidlib.uuid4())
    if PLACEHOLDER in code:
        code = code.replace(PLACEHOLDER, my_uuid)
    elif args.uuid:
        print("警告：代码里没有占位符，--uuid 未生效，请确认代码里的 UUID 与客户端一致",
              file=sys.stderr)

    r = upload_script(token, account, args.name, code)
    if not r.get("success"):
        print("部署失败：", r.get("errors"), file=sys.stderr)
        return 1
    print(f"Worker {args.name} 部署成功")

    host = args.domain
    if args.domain:
        print("绑域名：", bind_domain(token, account, args.name, args.domain))
    else:
        sub = call(token, "GET", f"/accounts/{account}/workers/subdomain")
        acct_sub = (sub.get("result") or {}).get("subdomain", "<你的子域>")
        call(token, "POST", f"/accounts/{account}/workers/scripts/{args.name}/subdomain",
             {"enabled": True})
        host = f"{args.name}.{acct_sub}.workers.dev"
        print("警告：未绑自有域名，暂用 workers.dev 地址。"
              "workers.dev 在中国大陆被 DNS 污染、基本连不上，正式用务必绑域名后重跑本脚本")

    print("\n把下面这个节点加进你的 Mihomo 配置，并给每个家宽节点加 dialer-proxy: \"FRONT\"：\n")
    print(f"""- name: "FRONT"
  type: vless
  server: {host}
  port: 443
  uuid: {my_uuid}
  tls: true
  servername: {host}
  network: ws
  udp: false
  ws-opts:
    path: "/" """)
    return 0


if __name__ == "__main__":
    sys.exit(main())
