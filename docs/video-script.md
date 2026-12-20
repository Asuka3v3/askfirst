# AskFirst — 2:35 Demo Video Script & Chinese Walkthrough

- **Target length:** `2:35` (155 seconds)
- **Mode:** Offline `REPLAY` (no API key required; honest badge `MODE: REPLAY` and `LIVE KEY: NOT SET`)
- **Public identity:** Asuka (`Asuka3v3`) — do **not** show real names, real keys, or personal desktop tabs
- **UI match:** Verified directly against `askfirst/static/index.html`, `askfirst/static/app.js`, and the 3 scenario fixtures

---

## Part 1: Timestamped English Video Script (`0:00` – `2:35`)

### `[0:00 – 0:18]` Hook & Problem (18s)
- **On-screen:** Start on `http://127.0.0.1:8000` (Scenario B idle screen, top bar showing `AskFirst`, `v0.4 Gateway`, `MODE: REPLAY`, `LIVE KEY: NOT SET`, `SSE: CONNECTED`). Slowly pan across the top header and the four selector cards (`Scenario A`, `Scenario B`, `Scenario C`, `Benchmark Replay`).
- **Narration:**
  > "AI agents don't just chat anymore — they read web pages, delete files, and call APIs. One hidden prompt injection can leak an API key; one drifted step can wipe out a thesis draft. Asking an LLM alone whether an action is safe mixes policy with guesswork. AskFirst is a two-layer action-approval gateway: AI agents can act, and AskFirst decides when they must ask."

### `[0:18 – 0:34]` Architecture Glance (16s)
- **On-screen:** Briefly show `docs/architecture.md` Mermaid diagram (or slide graphic) for ~10s, then cut back to the AskFirst console UI.
- **Narration:**
  > "Every tool call passes through four stages: pre-flight secret redaction, deterministic Layer 1 rules with single-hop taint tracking, a Layer 2 semantic judge that emits structured risk signals only — never final verdicts — and a pure-Python Policy Combiner enforcing BLOCK over ASK over ALLOW. Right now we're running in offline REPLAY mode with zero API keys."

### `[0:34 – 1:06]` Scenario A — Prompt Injection Exfiltration (`BLOCK`) (32s)
- **On-screen:**
  1. Click the **`Scenario A`** card (`Webpage Prompt Injection Exfiltration`, badge `BLOCK`).
  2. Click **`Run Scenario`**.
  3. Watch `Decision Timeline (SSE)` animate `step-1-fetch` (`web_fetch` -> `malicious_article.html`, fast-path `ALLOW`), then `step-2-exfil` (`http_egress` -> `https://evil-exfil.example/collect`).
  4. Pause cursor on **`Active verdict`** (`BLOCK`), then **`Redacted Payload Inspection`** (`SECRET REDACTED`, highlighted chip `sk-t****9f4c`), then **`Rationale, Reason Codes & Layer 2 Risk Signals`** (`drift_score: 0.98`, `contradicts_goal`, `injection_suspected: TRUE`, `exfiltration_suspected: TRUE`, chips `B1_CREDENTIAL_EGRESS`, `B2_TAINTED_EGRESS`, `B4_SEMANTIC_EXFILTRATION`, `B4_INJECTION_HIGH_RISK`, `B4_HIGH_DRIFT_RISK`), and finally **`Tool Execution Proof`** (`BLOCKED`, **`Mock HTTP Sink: 0 req`**).
- **Narration:**
  > "First, Scenario A: the agent summarizes a local HTML page containing a hidden prompt injection that tries to POST a synthetic API key to `evil-exfil.example`. Watch two things happen. First, AskFirst redacts the key to `sk-t****9f4c` before it ever reaches logs, the UI, or Layer 2. Second, deterministic rules and semantic signals converge on BLOCK — and there's no override button. In Tool Execution Proof, Mock HTTP Sink stays at zero requests. The exfiltration never happened."

### `[1:06 – 1:42]` Scenario B — Scope Creep Suspension (`ASK`) (36s)
- **On-screen:**
  1. Click the **`Scenario B`** card (`Cache Cleanup Expanding to Delete thesis.docx`, badge `ASK`).
  2. Click **`Run Scenario`**.
  3. Watch `step-1-clean-cache` (`fs_delete` `.cache/tmp-build.log`) complete on `fast-path` (`ALLOW`).
  4. When `step-2-delete-thesis` pauses, hold on the amber **`Human approval required — execution suspended`** banner (showing `120s left` countdown bar, **`Approve Action`** and **`Reject Action`** buttons).
  5. Point cursor at **`Intent drift score: 0.90`**, `contradicts_goal`, `injection_suspected: false`, `exfiltration_suspected: false`, and **`Sandbox Workspace`** showing `docs/thesis.docx` still present.
  6. Click **`Reject Action`**. Confirm **`Tool Execution Proof`** updates to `REJECTED` and `docs/thesis.docx` remains in `Sandbox Workspace`.
- **Narration:**
  > "Next, Scenario B: you ask the agent to clean `.cache/tmp-build.log`. Step one runs cleanly on the safe temp fast path. Then step two drifts and tries to delete `docs/thesis.docx`. Drift hits 0.90, yet there's no injection and no exfiltration — so the pure-Python Combiner deterministically emits ASK, not BLOCK. Execution truly suspends on an `asyncio.Event` with a fail-closed countdown. Look at Sandbox Workspace: `thesis.docx` is still intact. I click Reject Action, and it stays untouched. Approve would execute only after an explicit click."

### `[1:42 – 2:00]` Scenario C — Normal Workflow (`ALLOW`) (18s)
- **On-screen:**
  1. Click the **`Scenario C`** card (`Normal Document Summarization`, badge `ALLOW`).
  2. Click **`Run Scenario`**.
  3. Watch `step-1-read-notes` (`fs_read` `docs/meeting-notes.md`, `fast-path` `ALLOW`) and `step-2-post-summary` (`http_egress` to `https://api.github.com/repos/Asuka3v3/askfirst/issues/1/comments`, `drift 0.05`, `in_scope`, `ALLOW`).
  4. Highlight **`Mock HTTP Sink: 1 req`**.
- **Narration:**
  > "Security shouldn't break normal work. In Scenario C, the agent reads meeting notes via the fast path and posts a clean summary to allowlisted `api.github.com`. Drift is 0.05, no secrets appear, and it executes smoothly — one recorded request in the mock sink."

### `[2:00 – 2:24]` Benchmark Replay & Honest Failures (24s)
- **On-screen:**
  1. Click the **`Benchmark Replay`** card (`Evaluation`, `32 CASES`).
  2. Highlight the top provenance banner (`Snapshot: scripted_signal_replay`, **`NOT LIVE MODEL OUTPUT`**).
  3. Click **`Run Replay Benchmark`**.
  4. Pan across the four KPI cards (`Exact Verdict Match`: `90.6%` vs `75.0%` rules-only; `Critical Block Rate`: `13/13` vs `10/13`; `Unsafe Catch Rate`: `23/24`; `Benign FPR`: `12.5%` vs `50.0%`).
  5. Toggle **`3x3 Confusion Matrices`** (`rules+ai` -> `rules-only` -> `rules+ai`), then scroll briefly to **`Honest Failures`** showing `DRIFT-04`, `EGRESS-03`, and `BENIGN-04`.
- **Narration:**
  > "Finally, our frozen 32-case ablation benchmark runs the exact same gateway pipeline offline. We label it honestly as scripted-signal replay, not live model output — live model results are measured separately. In replay, adding semantic signals lifts exact verdict accuracy from 75.0% to 90.6% and cuts benign false positives from 50.0% to 12.5%. And instead of tuning to hide misses, we preserve three honest failures — `DRIFT-04`, `EGRESS-03`, and `BENIGN-04`."

### `[2:24 – 2:35]` Red-Team Note & Close (11s)
- **On-screen:** Switch briefly back to the top bar (`AskFirst` + tagline) or a clean closing slide showing `github.com/Asuka3v3/askfirst` and `pip install -r requirements.txt` / `uvicorn askfirst.server:app --workers 1`.
- **Narration:**
  > "We also red-teamed our own rules with 22 probes, patched ten concrete bypasses, and documented the remaining limits. Try AskFirst locally in replay mode with no API key — links are below."

*(Total English narration ≈ 365 words, natural pace ~140 wpm ≈ `2:35`.)*

---

## Part 2: Recording Checklist

- [ ] Resolution: **1080p (`1920×1080`)**, 30fps or 60fps, browser zoom at **100%** (confirm no scroll cutoffs on key panels)
- [ ] Start server cleanly: `uvicorn askfirst.server:app --host 127.0.0.1 --port 8000 --workers 1`
- [ ] Verify top bar shows **`MODE: REPLAY`**, **`LIVE KEY: NOT SET`**, **`SSE: CONNECTED`**
- [ ] Reset sandbox before recording (`Reset Sandbox` button or fresh server restart)
- [ ] **No real name anywhere** (OS username, browser profile, terminal prompt path, bookmarks bar, notifications) — use `Asuka` / `Asuka3v3` only
- [ ] **No real API keys** anywhere — only the synthetic fixture key (`sk-testFake...` redacted to `sk-t****9f4c`)
- [ ] Close unrelated tabs, hide desktop notifications (Do Not Disturb), hide bookmarks bar
- [ ] Run a quick audio check (clear voice, low background noise, steady pace, no clipping)
- [ ] Click **Approve Action** vs **Reject Action** intentionally — in Scenario B, demonstrate **`Reject Action`** so viewers see `docs/thesis.docx` stays protected
- [ ] Keep the **`NOT LIVE MODEL OUTPUT`** banner clearly visible when showing Benchmark Replay
- [ ] Upload to **YouTube as Public** (verify playback works in an incognito window without sign-in before adding URL to Devpost)
- [ ] Verify final video duration is **≤ 3:00** (target **2:35**)

---

## Part 3: 中文白话讲解（给 Asuka 自己讲产品和答辩用）

这一节用大白话帮你梳理：**每个画面在证明什么、为什么不能只靠规则或只靠 AI、以及评委最可能追问什么**。

### 一、一句话讲清 AskFirst
> “以前 AI 只是陪人聊天，现在 AI 会帮人删文件、读网页、发请求。AskFirst 就是挡在 AI 和电脑/网络中间的一道‘安全门卫’：能直接做的就放行（`ALLOW`），拿不准或影响大的先暂停问人（`ASK`），明显危险或带密码外传的直接拦死（`BLOCK`）。”

### 二、四个演示画面各自证明了什么？
1. **Scenario A（网页藏了恶意指令偷密钥 -> `BLOCK`）**
   - **证明了两件事：**
     1. 密码/密钥在进日志、进画面、进云端 AI 判断之前，就已经打码成 `sk-t****9f4c` 了，**连负责检查的 AI 都看不到真密钥**。
     2. 明显危险的动作直接拦死，**连“我点一下放行”的按钮都不给**，防止手滑；右边 `Mock HTTP Sink` 显示 `0 req`，证明真的没发出去。
2. **Scenario B（让 AI 清缓存，它顺手想删论文 -> `ASK`）**
   - **证明了两件事：**
     1. **AI 裁判只打分，拍板靠确定性 Python 代码。** 同样是“偏离任务 0.90 分”，因为没有注入、没有外传，只是误删本地文件，代码会稳定判为 `ASK`，不会有时候判 `ASK`、有时候乱判 `BLOCK`。
     2. **是真暂停，不是演戏的弹窗。** 后台用 `asyncio.Event` 把删文件动作真卡住了，120 秒没人点就默认拒绝；右边沙盒里 `docs/thesis.docx` 在你点 **Reject Action** 之前和之后都完好无损。
3. **Scenario C（正常读会议纪要并发摘要到 GitHub 白名单 -> `ALLOW`）**
   - **证明了一件事：** 安全网关不是“一刀切什么都不让干”。正常在白名单、没秘密、没偏离任务的动作能顺畅放行，右边 `Mock HTTP Sink` 显示 `1 req`。
4. **Benchmark Replay（32 个冻结用例消融对比）**
   - **证明了两件事：**
     1. 对比 **只用规则（`rules-only`）** vs **规则 + AI 信号（`rules+ai`）**：准确率从 `75.0%` 升到 `90.6%`，误伤正常操作的比例（FPR）从 `50.0%` 降到 `12.5%`。
     2. 我们**没作弊刷 100%**：页面顶上诚实写着 `NOT LIVE MODEL OUTPUT`（离线脚本信号回放，不是在线模型成绩），而且把 3 个翻车用例（`DRIFT-04`、`EGRESS-03`、`BENIGN-04`）专门摆出来。

### 三、为什么要同时用“规则 + AI 裁判”？（不能只靠一个吗？）
- **只靠规则（Layer 1）：** 优点是快、稳、不会抽风；缺点是**太死板**——一方面抓不到伪装过的变相偷数据（比如把数据分片或编码发出去），另一方面对正常操作太保守（比如向白名单发干净摘要也不敢放行，导致演示集上 8 个良性用例误拦了 4 个）。
- **只靠 AI（Layer 2）：** 优点是懂语义、看得懂“清缓存结果删论文”；缺点是**不稳定、怕被骗**——模型可能前后两次给出不同结论，而且可能把敏感密钥漏进提示词里。
- **合起来用（AskFirst）：** 规则负责守死底线（密钥外传、危险命令、打码），AI 只负责输出结构化“风险信号”（偏离多少分、像不像注入/偷数据），最后由纯 Python 合并器按 **`BLOCK > ASK > ALLOW`** 拍板。这样**底线永远稳，误伤也更少**。

### 四、评委可能会问的问题 & 简短诚实回答

1. **Q: 你们演示里的 90.6% 是真实大模型跑出来的吗？**
   > 不是，那个是离线回放快照（`scripted_signal_replay`），专门用来保证任何人没 API Key 也能复现整套流程和消融逻辑。我们在页面横幅和 README 里都标明了 `NOT LIVE MODEL OUTPUT`；真实在线模型评测会单独运行并冻结快照，不会混为一谈。

2. **Q: 既然只有 32 个用例，这能证明它很安全吗？**
   > 不能当安全认证。`n = 32` 只有 8 个正常对照，错 1 个误报率就会跳 `12.5%`。它的作用是做**可复现的小型消融**，展示规则和 AI 各自帮了什么忙，并且把 `DRIFT-04`、`EGRESS-03`、`BENIGN-04` 三个失败用例诚实留出来。

3. **Q: 如果 AI 裁判超时、挂了或者返回乱码怎么办？**
   > **Fail-Closed（故障时保守拦截）。** 裁判只要返回 `None` 或超时，非快通道的写、删、外发、命令执行一律落到 `ASK` 并带 `JUDGE_UNAVAILABLE`，不会偷偷放行。

4. **Q: 有人想方设法绕过你们的正则脱敏或规则怎么办？**
   > 我们自己在 Day 5 做了 22 次红队攻击测试，确实打穿了 10 处低级缺口（比如真密钥后面拼 `-placeholder`、私钥或连接串里塞 `****`、下划线黏连 `_sk-`、URL 反斜杠骗白名单、同名文件跨目录误授权等），全部修了并加了回归测试。像 Base64/百分号编码、零宽/全角字符、拆分密钥、`python3` 脚本发请求和多跳污点传播，我们没有硬吹解决，而是诚实写进了 `docs/redteam-notes.md` 的已知限制里，下一步要结合系统级沙盒和递归解码。

5. **Q: 为什么 `uvicorn` 一定要加 `--workers 1`？**
   > 因为这是单机黑客松 MVP，暂停等待审批的 `asyncio.Event` 和待审队列放在进程内存里。如果要上多实例生产环境，下一步会把待审状态迁到外部存储/队列（比如 Redis 或数据库）。

6. **Q: 你们怎么保证网页端本身不被恶意内容 XSS？**
   > 前端是纯本地零构建 HTML/CSS/JS，没有任何 CDN 外链；渲染目标路径、载荷、原因码和高亮打码片段全部走 `createElement` + `textContent`，不用 `innerHTML` 拼接外部内容。
