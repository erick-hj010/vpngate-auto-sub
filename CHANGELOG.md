# 升级日志

每条写清：改了什么、修的是哪个 bug、怎么验的。新的在上。

## 2026-12-10 · README 补获取方式

- **问题**：README 没写怎么克隆/安装，只有「把链接发给智能体」，手动用户和想装技能的人找不到入口。
- **修法**：README 加「获取」一节（`git clone` + `npx skills add erick-hj010/vpngate-auto-sub`）；SKILL.md 补 frontmatter（name/description），skills CLI 才能识别。已实测 `npx skills add` 安装成功。
- **定位**：不止 Muse——面向所有智能体。README 明写 Muse / Codex / Gemini CLI / OpenCode / Cursor / Antigravity 等 20 多种都认（skills CLI 实测安装输出即含这些），仓库内无任何单一品牌绑定。

## 2026-12-10 · 数据面黑洞修复（cipher 顺序）

- **bug**：生成的节点配置把 `data-ciphers` 写成 `[AES-128-GCM, AES-256-GCM, 节点自身cipher]`。Mihomo 1.19.34 按列表第一个 cipher 跑数据面，节点是 AES-128-CBC 时握手能过、数据全黑洞（dial 全部超时），表现就是「池子看着活、实际断线」，钉死入口的生产路径实测（gw-path）也因此长期 FAIL。
- **修法**：`harvest.py`、`build_clash.py` 生成配置时 `data-ciphers` 只写节点自己声明的那一个 cipher。
- **验证**：同一节点三种写法对照实测——GCM 在前：超时；只写 CBC / CBC 在前：0.8 秒返回正确出口 IP。生产网关打补丁后重跑收割，gw-path 转 PASS。

## 2026-12-10 · 安全修复（外部测评指出，三条全属实）

- **高危 bug**：收割器测活时把志愿者清单里的 OpenVPN 配置原样喂给真 openvpn，没有过滤危险指令。恶意条目塞 `script-security 2` + `up` 脚本即可在网关机上以 root 执行任意命令，cron 每 30 分钟自动跑等于定时开后门。
  - 修法：测活前剔除危险指令（`script-security`、`up/down`、`route-up`、`plugin`、`management`、改路由/读本地文件类等），openvpn 调用强制 `--script-security 0`；SKILL.md 写明此纪律不许拆。
  - 验证：塞了恶意指令的配置实测，危险行全被剥掉，正常节点不受影响。
- **中危 bug**：拉节点清单有 http 明文兜底，被中间人篡改可喂毒清单，正好接上高危那个洞。
  - 修法：只走 https，拉不到大声失败、保留旧配置，不降级明文。
- **低危（保留）**：IP 干净度检测走 ip-api 明文接口——免费档只有 http、https 是付费功能。判定只影响排位、不决定任何执行，伪造答案最坏让一轮排位不准，故保留并在代码里注明。
- **顺带修**：钉死节点出口 IP 核查原走 http 且流量穿过被测节点本身，节点可伪造回包冒充出口 IP；改走 https 回显服务。

## 2026-12-10 · DNS 泄漏修复

- **bug**：网关/客户端 DNS 查询不走隧道，从本地解析器出，出口 IP 与 DNS 解析器不同国，等于泄漏真实位置。
- **修法**：四种形态统一——网关侧 DoH 经节点组出（`https://8.8.8.8/dns-query#组名`），客户端 fake-ip + DNS 走隧道；节点全灭时 DNS 一并断、不回退本地解析（宁断不漏）。
- **验证**：实测出口 IP 与 DNS 解析器同为日本。

## 2026-12-10 · 形态四（Worker 前置）审核修复

- **bug**（Gemini 审核指出）：域名绑定用 POST 新建、重复绑会冲突；zone 匹配不是最长后缀、子域可能绑错 zone；绑定失败不报错、静默继续；Worker socket 不清理、入参不校验。
- **修法**：绑定改 PUT upsert、最长后缀匹配 zone、绑定失败硬报错；`build_clash.py` 加 `--tcp-only` 过滤；Worker 补 socket 清理与校验；补 worker-merge 模板与交叉引用对齐。

## 2026-12-10 · 形态四新增 + 入口分档

- 新增无服务器形态：Cloudflare Worker 前置（VLESS-WS 拨号 VPN Gate 节点），国内实测端到端通。
- 免费机端口受限时入口分三档：端口映射 / 只有 HTTPS 暴露走 WS 入口 / Cloudflare 命名隧道。

## 2026-12-10 · v3 技能包重构

- 仓库从「给人用的工具」重构成「给人和任何智能体用的技能包」：SKILL.md 为主体（四种形态、选形态表、保鲜表、交付纪律、故障速查），`scripts/` 收割器通用化（路径/端口/密码参数化、首跑自动生成密码），`templates/` 配置模板，短 README。

## 2026-12-09 · v2.1

- **bug**：同一 IP 多条记录重复入池；候选被淘汰后池子补不满；临时文件多进程同名互踩。
- **修法**：IP 去重、候选回填、临时文件带 pid。

## 2026-12-09 · v2

- argparse CLI、内置拉清单；**bug**：池子为空时仍写出空订阅覆盖旧的——加空池守卫，失败保留上一份好配置。

## 2026-12-09 · init

- 首版：拉清单 → ip-api 验 hosting/proxy 分层（hosting 才算 flagged，proxy 只降位）→ 生成带自动测速组的 Mihomo 订阅。
