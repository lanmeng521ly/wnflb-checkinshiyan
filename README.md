# 福利吧论坛自动签到（账号密码版）

基于 [appcctv/wnflb-checkin](https://github.com/appcctv/wnflb-checkin) 二次开发。
原版只支持 Cookie 签到，本版新增 **账号密码登录**：Cookie 过期后自动用账号密码重新登录，
登录验证码用 [ddddocr](https://github.com/sml2h3/ddddocr) 自动识别。

论坛：`https://www.wnflb2023.com/` （Discuz! X3.4）

> **2026-12 更新**：论坛把登录验证码从「条件触发」改成了「默认强制」，旧版登录必失败
> （`抱歉，验证码填写错误`）。本版已适配，详见下方 [变更记录](#变更记录) 与
> [登录验证码流程（现行）](#登录验证码流程现行)。

---

## 逆向分析结论（已确认的接口）

| 功能 | 方法 / 地址 | 说明 |
|------|------------|------|
| 登录页 | `GET member.php?mod=logging&action=login` | 返回 `formhash`、`loginhash`、验证码 `idhash` |
| 验证码模板预热 | `GET misc.php?mod=seccode&action=update&idhash={idhash}&inajax=1` | 浏览器加载页面后由 JS 调用；**必须先调**，否则后面 `action=check` 会误判 |
| 验证码图片 | `GET misc.php?mod=seccode&update={rand}&idhash={idhash}` | 同一 session 拉取，**必须带同源 Referer**，否则被 WAF 返回 `Access Denied` |
| 验证码校验 | `GET misc.php?mod=seccode&action=check&inajax=1&modid=member::logging&idhash={idhash}&secverify={code}` | 浏览器在最终提交前调用，正确时返回 `<root><![CDATA[succeed]]></root>` |
| 提交登录（现行） | `POST member.php?mod=logging&action=login&loginsubmit=yes&loginhash={loginhash}` | 字段：`formhash` `referer` `loginfield=username` `username` `password` `questionid` `answer` `cookietime` `seccodehash` `seccodemodid=member::logging` `seccodeverify` |
| 提交登录（旧版二次挑战，保留兜底） | `POST member.php?mod=logging&action=login&loginsubmit=yes&loginhash={loginhash}&inajax=1` | 凭据由 `auth` 令牌关联，**不重发账号密码**；字段为 `formhash` `referer` `auth` `questionid` `answer` `seccodehash` `seccodemodid` `seccodeverify` |
| 签到 | `GET plugin.php?id=fx_checkin:checkin&formhash={A}&{B}&inajax=1` | `fx_checkin` 插件，formhash 从首页 HTML 里 `fx_checkin:checkin&formhash=...` 提取 |

### 登录验证码流程（现行）

**关键变化：登录页现在默认就带验证码，不再按 IP 信誉条件触发。**

`GET member.php?mod=logging&action=login` 返回的 HTML 里（桌面版）：

```html
<span id="seccode_cSK39FBq"></span>
<script>updateseccode('cSK39FBq', '<div class="rfm">...<sec>...</sec>...</div>', 'member::logging');</script>
```

注意这里**没有** `<input name="seccodehash">` 隐藏域——Discuz 的做法是页面加载后由 JS 去
`misc.php?mod=seccode&action=update` 取回模板，再动态注入 `seccodehash` / `seccodeverify`。
所以只靠正则扫 `name="seccodehash"` 是扫不到的，必须从 `updateseccode('IDHASH'` 或
`id="seccode_IDHASH"` 里取 `idhash`。

手机版（`&mobile=2`）则直接写在 HTML 里：

```html
<input name="seccodehash" type="hidden" value="SDX01" />
<input type="text" id="seccodeverify_SDX01" name="seccodeverify" />
```

脚本对两种形态都做了兼容。

**脚本处理步骤：**

1. `GET` 登录页，解析 `formhash` / `loginhash` / 验证码 `idhash`；
2. 调一次 `action=update` 预热（浏览器行为，不调会导致后续 check 误判）；
3. 拉验证码图片 → ddddocr 识别 → `action=check` 预校验；
   预校验失败就换图重试（最多 4 张）；
4. 带 `seccodehash` + `seccodemodid` + `seccodeverify` 提交登录；
5. 用首页 `discuz_uid` 是否为非 0 做权威判定（不信任提示文案）。

**字段必要性（用假账号做对照实验反推，2026-12-01 实测）：**

| 提交字段 | 服务端返回 | 判定 |
|---|---|---|
| `seccodehash` + `seccodemodid` + `seccodeverify`（均正确） | `登录失败，您还可以尝试 4 次` | ✅ 验证码**被接受**，进入密码校验 |
| `seccodehash` + `seccodeverify`（无 modid） | `登录失败，您还可以尝试 1 次` | ✅ 也通过 |
| 仅 `seccodeverify`（无 seccodehash） | `抱歉，验证码填写错误` | ❌ **seccodehash 必需** |
| 全部不带 / `seccodeverify` 留空 | `抱歉，验证码填写错误` | ❌ |

> **结论：`seccodehash` + `seccodeverify` 必须一起提交。**

### 旧版「二次验证码挑战」流程（已保留为兜底）

历史行为：论坛按 IP 信誉动态决定是否要验证码，被判定为风险 IP 时登录**提交之后**才下发
"请输入验证码后继续登录" + 一个 `auth` 一次性令牌。脚本保留该分支，万一论坛对某些 IP
又切回老流程仍可自动走完：

1. 首次 `POST` 提交账号密码（不带验证码）→ 被挑战，从响应取 `auth`；
2. 带 `auth` 拉挑战页，解析出 `formhash` / `loginhash` / `idhash`；
3. 拉取验证码图片（ddddocr 识别），先调 `action=check` 校验通过；
4. 二次 `POST` 提交（`auth` + 验证码，**不重发账号密码**，URL 带 `inajax=1`）完成登录。

---

## 方式一：GitHub Actions（推荐）

1. **Fork** 本仓库到你的账号。
2. 进入 `Settings → Secrets and variables → Actions → New repository secret`，添加：
   - `FORUM_USERNAME`：论坛账号（**必填**）
   - `FORUM_PASSWORD`：论坛密码（**必填**）
   - `FORUM_COOKIE`：（可选）直接填 Cookie 字符串，优先级高于账号密码登录
   - `PUSHPLUS_TOKEN` / `SERVERCHAN_KEY`：（可选）微信推送通知
3. 进入 `Actions` 标签页，手动 **Run workflow** 跑一次验证；之后会按 cron
   （北京时间 01:00 / 22:00）自动运行。
4. **Cookie 通过 GitHub Cache 跨运行持久化**：首次运行走账号密码+验证码登录，
   成功后 Cookie 经 `actions/cache` 缓存；之后的运行自动恢复复用，**跳过登录与验证码**直接签到。
   Cookie 过期（或 Cache 超过保留期被清理）时，脚本会检测失效并自动重新登录一次。
   > 缓存采用**固定 key** + 仅在「重新登录成功」时删旧存新：cookie 没过期不生成新缓存、生成新缓存的同时旧的被删除，**不会无限累积**。

> ⚠️ **安全建议：Fork 后把仓库改为私有（强烈推荐）**。Cache 里存的是含登录会话令牌（`auth`）的 `cookies.json`，
> GitHub 官方明确：**公开仓库中任何人都能通过 PR 后读取 cache 内容**，等于把登录态暴露给所有人。
> 请按下方「安全建议」一节把本仓库设为 **Private**，cache 即仅你自己可见，自动刷新又零维护。
> 本地（固定 IP）运行同样由 `cookies.json` 复用。若 Actions 连不上论坛（网络原因），可改用本地运行或自建国内 runner。

---

## 方式二：本地运行

```bash
pip install -r requirements.txt

# 方式 A：用账号密码
python wnflb_checkin.py --username "你的账号" --password "你的密码"

# 方式 B：直接用 Cookie（兼容旧版）
FORUM_COOKIE="xxx=yyy; ..." python wnflb_checkin.py

# 仅解析登录页 + 试识别验证码（无需账号，排查用）
python wnflb_checkin.py --inspect

# 忽略本地 cookies.json，强制走账号密码登录（排查登录问题时用）
python wnflb_checkin.py --force-login

# 调试：把登录页/提交响应/挑战页 dump 到当前目录
WNFLB_DEBUG=1 python wnflb_checkin.py
```

Windows 用户也可双击 `test_local.bat`，按提示输入账号密码（密码不会被写入文件）。

登录成功后会在当前目录生成 `cookies.json`，下次运行优先复用，**无需重复输入密码**。

### 排查问题

```bash
# 先看登录页解析是否正常（不需要账号密码）
python wnflb_checkin.py --inspect
```

正常输出类似：

```
=== 登录页解析结果 ===
  页面长度   : 24013
  formhash   : 07f9ec65
  loginhash  : Lk6z1
  需要验证码 : True
  idhash     : cSLhezI3
  seccodehash: cSLhezI3
  auth 令牌  : (无，说明不是旧版二次挑战流程)
  验证码图片 : 847 字节，魔数 b'\x89PNG'
  OCR 识别   : exPj
  预校验     : True
======================
```

- 如果 `预校验: False` 多次出现 → ddddocr 识别率问题，检查图片是否正常下载（魔数应为 `b'\x89PNG'`）。
- 如果 `验证码图片 : 拉取失败` → 大概率是 WAF 拦截，检查 `Referer` 是否被中间层改写。
- 如果 `formhash` 为 `None` → 登录页结构变了，需要更新正则。

---

## 安全建议（强烈推荐 Fork 后改为私有）

Cookie 持久化依赖 `actions/cache`，而 cache 里存的是含登录会话令牌（`auth`）的 `cookies.json`。

**为什么必须私有**：GitHub 官方文档原文——*"Anyone with read access can create a pull request on a repository and access the contents of a cache."*
即**公开仓库中任何人都能通过 fork 你的仓库并发起 PR 来读取 cache 内容**。

**怎么改成私有（3 步）**：

1. 进入本仓库页面，点右上角 **⚙️ Settings（设置）**；
2. 拉到页面**最底部**的 **⚠️ Danger Zone（危险区域）**，点 **Change repository visibility（更改仓库可见性）**；
3. 在弹出框里选 **Private（私有）**，按提示确认。


改完后：cache 只有你和协作者可见，自动刷新、零维护，是最省心的自用方案。

**其他可选方案（如坚持公开仓库）**：

- **不要接受别人的 PR**


## 说明 / 注意

- 论坛响应头声明 `charset=utf-8`，但**页面里混有少量 GBK 字节**（实测在
  `<div title="蓝色">` 这类主题名处，字节 `\xc0\xb6` = "蓝"），整页做严格 UTF-8 解码必然失败。
  脚本改为**容错解码**（声明的编码优先，`errors="replace"` 只丢坏字节），
  不再像旧版那样"严格解码失败就换下一个编码"导致整页落到 latin-1 而全站乱码。
- 验证码识别率依赖 ddddocr，实测单张约 87%，脚本最多换 4 张图重试（`MAX_CAPTCHA_TRIES`），
  综合成功率 > 99.9%；仍失败则报错退出。
- 若连续输错密码，论坛会返回 `密码错误次数过多，请 15 分钟后重新登录`。脚本识别到该提示
  会**立即停止**，不会继续重试把账号锁得更久。遇到请等 15 分钟再跑。
- 若论坛改版（formhash 字段名、签到插件变动、验证码形态变动），先看 `--inspect` 输出，
  再相应调整正则。

---

## 变更记录

### 2026-12-01（第三次）— 修复「已载入 Cookie 时登录必然失败」（Cookie domain 冲突）

**现象**：前两次修复后，**不带本地 Cookie** 跑能成功，但 GitHub Actions 上
（`[1] 已载入 Cookie` 分支）依旧失败：

```
[1] 已载入 Cookie，校验登录态 ...
  -> Cookie 已过期
[2] 使用账号密码登录 ...
  [验证码] 第 1 张识别为 cVm8，预校验通过
[登录] 第 1 轮失败: 登录失败（未进入登录态）
```

**根因：requests 的 cookie jar 里出现了同名不同 domain 的重复 cookie。**

本地载入过期 Cookie 时用的是：

```python
session.cookies.update(data)          # <- 写入的 cookie domain = ""（空字符串）
```

而服务器登录成功后 `Set-Cookie` 下发的是 `domain=www.wnflb2023.com` 的同名 cookie。
requests 认为这是**两个不同的 cookie**，并存不覆盖：

```
S5r8_2132_auth   x2  [('',                 'STALEauthVALUE'),
                      ('www.wnflb2023.com', 'bff0tGQ2d%2F2XOU...')]
S5r8_2132_sid    x2  [('',                 'STALEsid'),
                      ('www.wnflb2023.com', 'EEVj3W')]
```

发请求时 domain="" 的那个排在前面，于是**服务器收到的是过期的旧 auth/saltkey/sid**，
判定为游客 —— 即使登录接口已经返回了「欢迎您回来」的成功页。
这就是「登录明明成功却报失败」的真正原因（不是海外 IP 风控）。

**对照实验（同一份 cookie，两种写法）**：

```
旧写法 Cookie 头: S5r8_2132_saltkey=STALEsalt00; ... S5r8_2132_auth=STALEauthVALUE; ...
                   ^ 仍是过期值，服务器判游客

新写法 Cookie 头: S5r8_2132_saltkey=FRESH...; ... S5r8_2132_auth=FRESH...; ...
                   ^ 服务器下发的新值生效，登录态正常
```

**修复**：

1. **`load_cookies()` 显式绑定 domain**：用 `session.cookies.set(k, v, domain=<论坛主机>, path="/")`
   代替 `session.cookies.update(dict)`，让本地 cookie 与服务器下发的落在同一 domain 下，
   后者可以正常覆盖前者。
2. **登录前 `purge_stale_cookies()`**：清掉本地载入的旧 cookie 再登录。
   旧 `auth`/`saltkey`/`sid` 会让服务器把请求仍归到「上一个已失效会话」；
   登录流程本身会重新拿到全套 cookie，清空是安全的。
3. **`save_cookies()` 去重**：同名 cookie 优先保存 domain 更具体的（服务器下发的），
   避免把过期值写回缓存、导致下次运行继续踩坑。
4. **失败兜底**：登录失败时换一个全新 `requests.Session()` 再试一次，排除会话状态污染。

**验证**：

- 用真实捕获页面 + 构造的过期 cookie 做离线回归，9 项全通过；
- 对照实验确认旧写法 Cookie 头确实带 `STALE`，新写法全部是新值；
- 实跑两条路径均正常：
  - **过期 Cookie 场景**（原失败场景）：`Cookie 已过期` -> 登录成功 -> 签到正常；
  - **有效 Cookie 场景**：`Cookie 有效，直接签到` -> 跳过登录。

### 2026-12-01（第二次）— 修复「登录明明成功却报失败」

**现象**：第一次修复后登录流程能跑通，但报错变成：

```
[验证码] 第 2 张识别为 EQ33，预校验通过
[登录] 第 1 轮失败: å¦‚æžœæ‚¨çš„æµè§ˆå™¨æ²¡æœ‰è‡ªåŠ¨è·³è½¬ï¼Œè¯·ç‚¹å‡»æ­¤é“¾æŽ¥
[FAIL] 登录失败: å¦‚æžœ...
```

**三个叠加的 bug**：

1. **编码解码错误（导致整页乱码）**
   论坛响应头写 `charset=utf-8`，但页面里混有少量 GBK 字节（`<div title="蓝色">` 处的
   `\xc0\xb6`）。旧版逻辑是"按候选编码逐个做**严格**解码，第一个成功就用"，
   严格 UTF-8 必然失败 → 回退到 gb18030 也失败 → 最终落到 **latin-1**，整页变成
   `å¦‚æžœ...` 这种乱码，所有正则全部失配。
   **修复**：改为容错解码（`errors="replace"`），只丢那 2 个坏字节，其余正常。

2. **把成功页当成失败页**
   登录成功后 Discuz 返回的是"操作成功、3 秒自动跳转"页：

   ```html
   <div id="messagetext" class="alert_right">
     <script>setTimeout("window.location.href ='https://...';", 3000);</script>
     <script>$('succeedlocation').innerHTML = '欢迎您回来，LV.7福光普照 xxx，现在将转入登录前页面';</script>
     如果您的浏览器没有自动跳转，请点击此链接
   ```

   旧版 `extract_message()` 先把 `<script>` 全剥掉，只剩最后那句"如果您的浏览器没有自动跳转"，
   然后被当成失败原因打印出来。**这句其实是成功页的兜底文案，不是错误。**
   **修复**：新增 `is_success_page()`，通过 `class="alert_right"` / `succeedmessage` /
   `欢迎您回来` / 自动跳转脚本识别成功页；`extract_message()` 对成功页统一返回空串。

3. **缺少"成功页快速通道"**
   **修复**：提交响应若是成功页，先验证首页 `discuz_uid` 即可确认登录，少打一次首页请求。

**验证**（用真实捕获的页面做离线回归，15 项全通过）：

- 真实成功页 / 登录后首页：解码无乱码、`discuz_uid=54320` 可解析、中文正确；
- `is_success_page(真实成功页)=True`、`extract_message(成功页)=""`；
- 错误页仍正确识别（"抱歉，验证码填写错误"）、风控页仍正确识别；
- 历史 GBK 页面、纯 UTF-8 页面均兼容。

**实测结果**：

```
[登录] formhash=155180e4 loginhash=Lx0Z5 验证码=需要(idhash=cSTKrMyY)
[验证码] 第 1 张识别为 C66E，预校验通过
  -> 登录成功（验证码已通过）
[3] 检查签到状态 ...
[OK] 今日已签到，无需重复操作
```

### 2026-12-01（第一次）— 修复登录验证码（重要）

**现象**：连续多日所有运行都失败：

```
[1] 已载入 Cookie，校验登录态 ...
  -> Cookie 已过期
[2] 使用账号密码登录 ...
  [登录] 获取登录页 ...
[FAIL] 登录失败: 抱歉，验证码填写错误
if(history.length > (BROWSER.ie ? 0 : 1)) {
document.write('[ 点击这里返回上一页 ]');
}
```

**根因**：论坛把登录验证码从「条件触发」改成了「默认强制」。

- 旧版第一步不带验证码直接 `POST`，服务端直接回 `抱歉，验证码填写错误`；
- 该响应里**没有 `auth` 令牌**，于是旧版 `do_login()` 里的
  `if not auth: return False, msg` 直接返回，"二次挑战"分支永远进不去；
- 推送里那段 `document.write(...)` 是错误页的内联 JS，被旧版 `extract_message()`
  当成消息抓出来了。

**修复内容**：

1. **登录流程改为「验证码优先」**：解析 `idhash`（从 `updateseccode('XXX'` 或
   `id="seccode_XXX"` 取）→ `action=update` 预热 → 拉图 → ddddocr 识别 →
   `action=check` 预校验 → 带 `seccodehash`+`seccodemodid`+`seccodeverify` 提交。
2. **保留旧的 `auth` 二次挑战分支**作为兜底。
3. **编码自适应**：不再写死 GBK（论坛已改 UTF-8，旧版会抛 `UnicodeDecodeError`）。
4. **提示信息提取先剥 `<script>`**：不再把错误页的内联 JS 当消息打印。
5. **风控保护**：识别到 `密码错误次数过多，请 15 分钟后重新登录` 立即停止。
6. **新增参数**：`--inspect`（只解析登录页 + 试识别验证码，不需要账号）、
   `--force-login`（忽略本地 Cookie 强制走登录）、`WNFLB_DEBUG=1`（dump 页面到当前目录）。

**验证**：

- `--inspect` 连续多次运行，验证码识别 + 预校验全部通过；
- ddddocr 单张准确率实测 7/8 ≈ 87.5%；
- 用假账号跑完整登录，服务端返回的是 `登录失败，您还可以尝试 N 次`（验证码已通过，
  进入密码校验），不再是 `验证码填写错误`；
- 单元测试（解析器 11 项）+ 端到端 mock 测试（5 项）全部通过，覆盖登录成功、风控锁定、
  验证码被拒换图重试、历史无验证码流程、已签到跳过、签到需登录等分支。

### 2026-11 — 登录成功日志改为干净文案

不再打印 Discuz 成功页内联 JS。

### 更早

- 修正运行时间说明、补充 cache 不累积说明；
- 新增 Fork 后改私有安全建议与具体操作步骤。
