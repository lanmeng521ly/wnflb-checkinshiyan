#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
福利吧论坛 (wnflb2023.com) 自动签到脚本 —— 2026-12 修复版
==========================================================
基于 Discuz! X3.4，支持两种认证方式：
  1. 账号密码登录（自动识别并破解登录验证码，ddddocr 识别）
  2. 直接传入 Cookie（兼容旧方式）

本次修复要点（对照 2026-12 线上实测）：
  * 论坛已改为 UTF-8 输出（响应头 Content-Type: text/html; charset=utf-8）。
    旧版强制按 GBK 解码，会抛 UnicodeDecodeError / 乱码，现已改为按 charset 自适应。
  * 登录页现在【默认就带验证码】：HTML 里只有 <span id="seccode_XXXX"></span>
    和 updateseccode('XXXX', ...) 调用，真正的 seccodehash 隐藏域由 JS 动态注入。
    旧版第一步不带验证码直接 POST，服务端直接回“抱歉，验证码填写错误”，
    且响应里【没有 auth 令牌】，于是旧版的二次挑战分支永远进不去 -> 登录必失败。
    新版：解析 idhash -> 拉验证码图 -> ddddocr 识别 ->（可选）action=check 预校验
    -> 带 seccodehash/seccodemodid/seccodeverify 提交。
  * 实测字段组合：seccodehash + seccodeverify 是必需的；缺 seccodehash 会报
    “验证码填写错误”，缺 seccodemodid 仍然可以登录成功。
  * 保留旧版 auth 二次挑战分支作为兜底（万一论坛对某些 IP 又改回去）。
  * 提示信息提取会先剥掉内联 <script>，不再把 JS 源码当错误信息打印出来。
  * 识别“密码错误次数过多，请 15 分钟后重新登录”这类风控提示并立即停止，
    避免继续尝试把账号锁得更久。

环境变量：
  FORUM_USERNAME   账号
  FORUM_PASSWORD   密码
  FORUM_COOKIE     直接传入的 Cookie 字符串（优先级高于 cookie 文件）
  COOKIE_FILE      Cookie 缓存文件路径（默认 cookies.json）
  PUSHPLUS_TOKEN   PushPlus 推送 token
  SERVERCHAN_KEY   Server 酱推送 key
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timezone, timedelta

import requests

# ========================= 配置 =========================
BASE_URL = "https://www.wnflb2023.com"
FORUM_URL = BASE_URL + "/forum.php"
LOGIN_PAGE_URL = BASE_URL + "/member.php?mod=logging&action=login"
TIMEOUT = 30
MAX_RETRIES = 3
RETRY_DELAY = 5

# 登录验证码：最多换几张图
MAX_CAPTCHA_TRIES = 4
# 整个登录流程最多重来几轮（每轮重新拉登录页，拿新的 formhash/loginhash/idhash）
MAX_LOGIN_ROUNDS = 3

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}

DEBUG = bool(os.environ.get("WNFLB_DEBUG"))


def dbg(*args):
    if DEBUG:
        print("  [debug]", *args)


def dump(name, text):
    if not DEBUG:
        return
    try:
        with open(name, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"  [debug] 已写出 {name}")
    except OSError:
        pass


# ========================= 工具函数 =========================

def get_cst_time():
    utc_now = datetime.now(timezone.utc)
    return (utc_now + timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")


def parse_cookies(raw):
    """Cookie 字符串 -> 字典"""
    cookies = {}
    for item in raw.split(";"):
        item = item.strip()
        if "=" in item:
            k, v = item.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


_CHARSET_RE = re.compile(r"charset\s*=\s*['\"]?([\w-]+)", re.I)
_META_RE = re.compile(rb"<meta[^>]+charset\s*=\s*['\"]?([\w-]+)", re.I)


def get_page_text(resp):
    """
    论坛响应头声明 charset=utf-8，但**页面里混有少量 GBK 字节**
    （典型位置：<div title="蓝色"> 这类主题名，实测字节 \\xc0\\xb6 = "蓝"）。
    所以整页做严格 UTF-8 解码必然失败。

    旧版做法是"严格解码失败就换下一个编码"，结果整页落到 latin-1，
    导致全站乱码（表现为 å¦‚æžœ... 这种），正则全部匹配不上 —— 这是
    "登录明明成功却报失败"的根因之一。

    现在改为：
      1) 先用声明的编码做 **容错解码**（errors="replace"），只丢坏字节；
      2) 只有当页面明确声明 GBK/GB2312 时，才优先按 gb18030 解；
      3) 最后兜底再尝试严格解码，避免极端情况。
    """
    raw = resp.content or b""

    declared = []
    m = _CHARSET_RE.search(resp.headers.get("Content-Type", "") or "")
    if m:
        declared.append(m.group(1).lower())
    m2 = _META_RE.search(raw[:4096])
    if m2:
        declared.append(m2.group(1).decode("ascii", "ignore").lower())

    def norm(enc):
        if enc in ("gb2312", "gbk", "gb18030"):
            return "gb18030"
        return enc

    ordered = []
    for enc in declared + ["utf-8", "gb18030"]:
        enc = norm(enc)
        if enc and enc not in ordered:
            ordered.append(enc)

    # 1) 容错解码：声明的编码优先，坏字节替换而不是整页换编码
    for enc in ordered:
        try:
            text = raw.decode(enc, "replace")
        except LookupError:
            continue
        # 坏字节太多说明这个编码根本不对，继续试下一个
        if text.count("\ufffd") <= max(4, len(text) // 2000):
            return text

    # 2) 兜底：严格解码（兼容历史 GBK 页面）
    for enc in ordered + ["latin-1"]:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "replace")


def fetch_forum(session):
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            return session.get(FORUM_URL, timeout=TIMEOUT)
        except requests.RequestException as e:
            print(f"  [网络] 第 {attempt}/{MAX_RETRIES} 次请求失败: {e}")
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)
    return None


# ========================= Cookie 读写 =========================

def load_cookies(session, raw_cookie, cookie_file):
    """
    把 cookie 载入 session。返回是否成功载入。

    ⚠️ 必须显式指定 domain/path，否则会埋下"登录成功但校验失败"的坑：
    session.cookies.update({...}) 写入的是 domain="" 的 cookie，而服务器
    Set-Cookie 下发的是 domain="www.wnflb2023.com" 的同名 cookie。requests 的
    cookie jar 会认为这是**两个不同的 cookie**并存，发请求时 domain="" 的那个
    排在前面，于是服务器收到的是**过期的旧值**，表现为"提交成功页却仍是游客"。
    """
    raw = None
    if raw_cookie:
        raw = parse_cookies(raw_cookie)
    elif cookie_file and os.path.exists(cookie_file):
        try:
            with open(cookie_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data:
                raw = data
        except Exception as e:
            print(f"  [Cookie] 读取缓存失败: {e}")

    if not raw:
        return False

    cookie_host = urllib.parse.urlparse(BASE_URL).hostname or ""
    for k, v in raw.items():
        # 显式绑定到论坛域名，避免与服务器下发的同名 cookie 重复
        session.cookies.set(k, v, domain=cookie_host, path="/")
    return True


def purge_stale_cookies(session):
    """
    登录前清掉本地载入的旧 cookie，只保留服务器本次会话必需的。

    原因：旧 cookie（尤其 auth/saltkey/sid）会让服务器认为请求仍属于"上一个
    已失效会话"，即使登录成功页返回了，后续请求仍可能带着旧的 auth 而被判游客。
    登录流程本身会重新拿到全套 cookie，所以清空是安全的。
    """
    try:
        session.cookies.clear()
    except Exception:
        pass


def save_cookies(session, cookie_file):
    """
    保存 cookie。同名 cookie 以 domain 更具体的为准（服务器下发的覆盖本地载入的），
    避免把过期的旧值写回缓存。
    """
    if not cookie_file:
        return
    try:
        picked = {}
        for c in session.cookies:
            prev = picked.get(c.name)
            if prev is None or len(c.domain or "") > len(prev.domain or ""):
                picked[c.name] = c
        data = {name: c.value for name, c in picked.items()}
        with open(cookie_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print(f"  [Cookie] 已保存到 {cookie_file}")
    except Exception as e:
        print(f"  [Cookie] 保存失败: {e}")


def check_logged_in(html):
    """
    检测页面是否处于登录态。
    最可靠信号：页面 JS 里的 discuz_uid（游客为 '0'，登录后为真实 UID）。
    """
    m = re.search(r"discuz_uid\s*=\s*'(\d+)'", html)
    if m:
        return m.group(1) != "0"
    if 'class="logout"' in html or "mod=logging&action=logout" in html:
        return True
    if 'name="username"' in html and 'name="password"' in html:
        return False
    return False


def verify_login(session):
    """访问论坛首页，判断是否已登录。返回 (bool, html)"""
    resp = fetch_forum(session)
    if resp is None:
        return False, ""
    html = get_page_text(resp)
    return check_logged_in(html), html


def is_success_page(html):
    """
    判断是不是 Discuz 的「操作成功」跳转页。

    成功页特征（实测 2026-12-01）：
      <div id="messagetext" class="alert_right">
        ... <script>setTimeout("window.location.href ='https://...';", 3000);</script>
        ... $('succeedlocation').innerHTML = '欢迎您回来，LV.7福光普照 z568822254，现在将转入登录前页面';
        ... 如果您的浏览器没有自动跳转，请点击此链接

    旧版把这些内联 JS 剥掉后只剩下最后那句"如果您的浏览器没有自动跳转"，
    于是把**成功页当成了失败**（这正是你看到的那条报错）。必须显式识别成功页。
    """
    if not html:
        return False
    if 'class="alert_right"' in html or "succeedmessage" in html:
        return True
    if "欢迎您回来" in html or "现在将转入登录前页面" in html:
        return True
    # 通用：提示页里带 3 秒自动跳转脚本
    if re.search(r"setTimeout\(\s*[\"']window\.location\.href", html):
        return True
    return False


def extract_message(html):
    """
    提取 Discuz 提示页正文；先剥掉内联 <script>，避免把 JS 源码当消息。

    注意：成功页剥掉 script 后只剩"如果您的浏览器没有自动跳转，请点击此链接"，
    这不是错误信息。这里在返回值上做归一：成功页统一返回 ""，由调用方用
    is_success_page() / discuz_uid 判定，避免误报。
    """
    if not html:
        return ""

    body = re.sub(r"<script\b[^>]*>.*?</script>", " ", html, flags=re.DOTALL | re.I)

    m = re.search(r'id="messagetext"[^>]*>(.*?)</div>\s*</div>', body, re.DOTALL)
    if not m:
        m = re.search(r'id="messagetext"[^>]*>(.*?)</div>', body, re.DOTALL)
    if not m:
        m = re.search(r'<em id="returnmessage[^"]*">(.*?)</em>', body, re.DOTALL)
    if not m:
        m = re.search(r'<!\[CDATA\[(.*?)\]\]>', body, re.DOTALL)
    if not m:
        return ""
    text = re.sub(r"<[^>]+>", " ", m.group(1))
    text = text.replace("&nbsp;", " ")
    text = re.sub(r"\s+", " ", text).strip()

    # 成功页剥完 script 只剩这句"自动跳转"提示，不是错误信息
    if "自动跳转" in text or "点击此链接" in text:
        return ""
    return text


# ========================= 验证码 =========================

_OCR = None


def get_ocr():
    global _OCR
    if _OCR is None:
        try:
            import ddddocr  # 仅在需要验证码时才 import
        except ImportError:
            print("  [验证码] 未安装 ddddocr，请先 pip install ddddocr")
            return None
        _OCR = ddddocr.DdddOcr(show_ad=False)
    return _OCR


def detect_captcha(html):
    """
    识别登录页/挑战页是否需要验证码，并提取关键参数。

    线上实测两种形态：
      A. 桌面版：页面只有 <span id="seccode_XXXX"></span>
         + updateseccode('XXXX', '<div class="rfm">...<sec>...</sec>...')
         —— 真正的 seccodehash 隐藏域由 JS 从 misc.php?mod=seccode&action=update
         的响应里注入，所以必须从 updateseccode / id="seccode_XXX" 里取 idhash。
      B. 手机版(mobile=2)：HTML 里直接有 <input name="seccodehash" value="XXXX">
    返回 dict: {needed, idhash, seccodehash, auth}
    """
    res = {"needed": False, "idhash": "", "seccodehash": "", "auth": ""}

    am = re.search(r'name="auth"\s+value=["\']([^"\']+)["\']', html)
    if am:
        res["auth"] = am.group(1)

    # 手机版：隐藏域直接给出
    sh = re.search(r'name="seccodehash"[^>]*value=["\']([A-Za-z0-9]+)["\']', html)
    if not sh:
        sh = re.search(r'value=["\']([A-Za-z0-9]+)["\'][^>]*name=["\']seccodehash', html)
    if sh:
        res["idhash"] = sh.group(1)

    # 桌面版：updateseccode('IDHASH', ...) / <span id="seccode_IDHASH">
    if not res["idhash"]:
        ih = re.search(r"updateseccode\(\s*['\"]([A-Za-z0-9]+)['\"]", html)
        if ih:
            res["idhash"] = ih.group(1)
    if not res["idhash"]:
        ih = re.search(r'id=["\']seccode_([A-Za-z0-9]+)["\']', html)
        if ih:
            res["idhash"] = ih.group(1)
    if not res["idhash"]:
        ih = re.search(r'id=["\']seccodeverify_([A-Za-z0-9]+)["\']', html)
        if ih:
            res["idhash"] = ih.group(1)
    if not res["idhash"]:
        sm = re.search(r"misc\.php\?mod=seccode(?:&amp;|&)update=[^&\"']+(?:&amp;|&)idhash=([A-Za-z0-9]+)", html)
        if sm:
            res["idhash"] = sm.group(1)

    res["seccodehash"] = res["idhash"]
    if res["idhash"] or res["auth"]:
        res["needed"] = True
    return res


def fetch_captcha_image(session, idhash):
    """拉验证码图片。必须带同源 Referer，否则会被 WAF 返回 Access Denied。"""
    url = f"{BASE_URL}/misc.php?mod=seccode&update={int(time.time() * 1000)}&idhash={idhash}"
    try:
        r = session.get(url, timeout=TIMEOUT, headers={"Referer": LOGIN_PAGE_URL})
    except requests.RequestException as e:
        print(f"  [验证码] 拉取图片异常: {e}")
        return None
    if r.status_code != 200 or len(r.content) < 100:
        print(f"  [验证码] 拉取图片失败(status={r.status_code}, len={len(r.content)})")
        return None
    # 校验确实是图片（PNG/JPEG 魔数），避免把 Access Denied 当图片识别
    if not (r.content.startswith(b"\x89PNG") or r.content.startswith(b"\xff\xd8\xff")):
        print(f"  [验证码] 返回的不是图片(可能被拦截), len={len(r.content)}")
        return None
    return r.content


def check_captcha_code(session, idhash, code):
    """
    调 Discuz 验证码校验接口（浏览器在提交前会发）。
    返回 True/False；它只用于提前筛掉识别错的图，不阻断后续提交。
    """
    url = (
        f"{BASE_URL}/misc.php?mod=seccode&action=check&inajax=1"
        f"&modid=member::logging&idhash={idhash}&secverify={urllib.parse.quote(code)}"
    )
    try:
        r = session.get(
            url, timeout=TIMEOUT,
            headers={"Referer": LOGIN_PAGE_URL, "X-Requested-With": "XMLHttpRequest"},
        )
    except requests.RequestException as e:
        print(f"  [验证码] 校验接口异常: {e}")
        return None
    return "succeed" in get_page_text(r)


def acquire_captcha_code(session, cap):
    """拉图 + ddddocr 识别 + 预校验，最多换 MAX_CAPTCHA_TRIES 张图。"""
    ocr = get_ocr()
    if ocr is None:
        return None

    idhash = cap["idhash"]
    # 先按浏览器行为调一次 update（让服务端把验证码模板/会话准备好），失败不影响
    try:
        session.get(
            f"{BASE_URL}/misc.php?mod=seccode&action=update&idhash={idhash}&inajax=1",
            timeout=TIMEOUT,
            headers={"Referer": LOGIN_PAGE_URL, "X-Requested-With": "XMLHttpRequest"},
        )
    except requests.RequestException:
        pass

    for attempt in range(1, MAX_CAPTCHA_TRIES + 1):
        img = fetch_captcha_image(session, idhash)
        if not img:
            time.sleep(1)
            continue
        try:
            code = (ocr.classification(img) or "").strip()
        except Exception as e:
            print(f"  [验证码] 第 {attempt} 次识别异常: {e}")
            continue
        if not code:
            continue
        ok = check_captcha_code(session, idhash, code)
        if ok is True:
            print(f"  [验证码] 第 {attempt} 张识别为 {code}，预校验通过")
            return code
        if ok is False:
            print(f"  [验证码] 第 {attempt} 张识别为 {code}，预校验未通过，换图")
            continue
        # 校验接口不可用（返回 None）时，直接用识别结果去提交
        print(f"  [验证码] 第 {attempt} 张识别为 {code}（未预校验）")
        return code
    return None


# ========================= 登录 =========================

def fetch_login_page(session):
    """GET 登录页，返回 (html, formhash, loginhash, idhash)"""
    try:
        resp = session.get(LOGIN_PAGE_URL, timeout=TIMEOUT)
    except requests.RequestException as e:
        print(f"  [登录] 获取登录页失败: {e}")
        return "", None, None, None
    html = get_page_text(resp)

    formhash = None
    m = re.search(r'name="formhash"\s+value=["\']([a-f0-9]+)["\']', html)
    if not m:
        m = re.search(r'value=["\']([a-f0-9]+)["\'][^>]*name=["\']formhash', html)
    if m:
        formhash = m.group(1)

    loginhash = None
    m = re.search(r"loginhash=([A-Za-z0-9]+)", html)
    if m:
        loginhash = m.group(1)

    cap = detect_captcha(html)
    return html, formhash, loginhash, cap["idhash"]


def _submit_login(session, formhash, loginhash, username="", password="",
                  cap=None, seccode="", auth="", challenge=False):
    """
    执行一次登录 POST。返回 (ok, msg, resp_html)。

    challenge=True 时走 Discuz 旧的「二次验证码挑战」：
      - 凭据已由第一次提交的 auth 令牌在服务端关联，无需重发账号密码
      - 字段：formhash/referer/auth/questionid/answer/
              seccodehash/seccodemodid=member::logging/seccodeverify
      - URL 带 &inajax=1
    """
    if challenge:
        data = {
            "formhash": formhash,
            "referer": BASE_URL + "/",
            "auth": auth,
            "questionid": "0",
            "answer": "",
            "seccodehash": (cap or {}).get("seccodehash", "") or "",
            "seccodemodid": "member::logging",
            "seccodeverify": seccode,
        }
    else:
        data = {
            "formhash": formhash,
            "referer": BASE_URL + "/",
            "loginfield": "username",
            "username": username,
            "password": password,
            "questionid": "0",
            "answer": "",
            "cookietime": "2592000",
        }
        # 关键修复：登录页带验证码时，必须同时提交 seccodehash + seccodeverify。
        # 只提交 seccodeverify（缺 seccodehash）服务端会直接判“验证码填写错误”。
        if seccode:
            data["seccodehash"] = (cap or {}).get("seccodehash") or (cap or {}).get("idhash") or ""
            data["seccodemodid"] = "member::logging"
            data["seccodeverify"] = seccode

    login_url = (
        f"{BASE_URL}/member.php?mod=logging&action=login"
        f"&loginsubmit=yes&loginhash={loginhash}"
    )
    if challenge:
        login_url += "&inajax=1"

    try:
        r = session.post(
            login_url, data=data, timeout=TIMEOUT,
            allow_redirects=True, headers={"Referer": LOGIN_PAGE_URL},
        )
    except requests.RequestException as e:
        return False, f"登录请求异常: {e}", ""

    txt = get_page_text(r)
    dump("debug_login_resp.html", txt)
    msg = extract_message(txt)

    # 快速通道：提交响应本身就是 Discuz 成功跳转页，直接确认登录成功，
    # 不必再多打一次首页（既快又少一次请求）
    if is_success_page(txt):
        logged, _ = verify_login(session)
        if logged:
            return True, "登录成功", txt
        # 成功页但首页仍显示游客（极端情况：cookie 没落地），继续走下面的判定

    # 权威判定：访问首页看 discuz_uid
    logged, _ = verify_login(session)
    if logged:
        return True, "登录成功", txt

    # 明确是失败提示页时，才把消息作为失败原因
    if 'class="alert_error"' in txt or "alert_error" in txt:
        return False, (msg or "登录失败（未进入登录态）"), txt
    return False, (msg or "登录失败（未进入登录态）"), txt


def is_rate_limited(msg):
    return ("次数过多" in msg) or ("15 分钟" in msg) or ("15分钟" in msg)


def is_captcha_error(msg):
    return "验证码" in msg and ("错误" in msg or "不正确" in msg or "填写" in msg)


def do_login(session, username, password):
    """
    账号密码登录。
    新流程（2026-12 实测）：登录页默认带验证码，先识别再提交。
    保留 auth 二次挑战作为兜底。
    """
    last_msg = "未知错误"

    for rnd in range(1, MAX_LOGIN_ROUNDS + 1):
        print(f"  [登录] 获取登录页(第{rnd}轮) ...")
        html, formhash, loginhash, _ = fetch_login_page(session)
        dump("debug_login_page.html", html)
        if not formhash or not loginhash:
            last_msg = "无法解析登录页(formhash/loginhash 缺失)"
            print(f"  [登录] {last_msg}")
            time.sleep(2)
            continue

        cap = detect_captcha(html)
        print(f"  [登录] formhash={formhash} loginhash={loginhash} "
              f"验证码={'需要(idhash=' + cap['idhash'] + ')' if cap['needed'] else '不需要'}")

        seccode = ""
        if cap["needed"]:
            seccode = acquire_captcha_code(session, cap)
            if not seccode:
                last_msg = "验证码识别失败"
                print(f"  [登录] {last_msg}，重新拉登录页重试 ...")
                continue

        ok, msg, resp_html = _submit_login(
            session, formhash, loginhash, username, password, cap, seccode
        )
        if ok:
            return True, "登录成功（验证码已通过）" if seccode else "登录成功"

        last_msg = msg
        print(f"  [登录] 第 {rnd} 轮失败: {msg}")

        # 风控锁定：立刻停止，避免把账号锁得更久
        if is_rate_limited(msg):
            return False, msg

        # 兜底：旧版 auth 二次挑战（万一论坛对某些 IP 又改回去）
        if not seccode:
            auth = cap.get("auth") or ""
            if not auth:
                am = re.search(r'name="auth"\s+value=["\']([^"\']+)["\']', resp_html or "")
                auth = am.group(1) if am else ""
            if auth:
                print("  [登录] 检测到 auth 二次挑战，走兼容分支 ...")
                ok2, msg2 = _do_challenge_login(session, auth)
                if ok2:
                    return True, msg2
                last_msg = msg2
                if is_rate_limited(msg2):
                    return False, msg2
                continue

        # 验证码错误 -> 下一轮重新拉登录页（新的 idhash）再识别
        if seccode and is_captcha_error(msg):
            print("  [登录] 验证码未通过，重新识别 ...")
            time.sleep(1)
            continue

        # 其它失败（密码错误等）：重试无意义，直接返回
        return False, msg

    return False, last_msg


def _do_challenge_login(session, auth):
    """旧版 auth 二次验证码挑战（兜底分支）。"""
    try:
        r = session.get(
            f"{BASE_URL}/member.php",
            params={"mod": "logging", "action": "login", "auth": auth},
            timeout=TIMEOUT, headers={"Referer": LOGIN_PAGE_URL},
        )
    except requests.RequestException as e:
        return False, f"获取挑战页异常: {e}"

    chtml = get_page_text(r)
    dump("debug_challenge_page.html", chtml)
    fh = re.search(r'name="formhash"\s+value=["\']([a-f0-9]+)["\']', chtml)
    lh = re.search(r"loginhash=([A-Za-z0-9]+)", chtml)
    auth2 = re.search(r'name="auth"\s+value=["\']([^"\']+)["\']', chtml)
    if auth2:
        auth = urllib.parse.unquote(auth2.group(1))
    cap = detect_captcha(chtml)
    if not (fh and lh and cap["needed"]):
        return False, "验证码挑战页解析失败"

    code = acquire_captcha_code(session, cap)
    if not code:
        return False, "验证码识别失败"

    ok, msg, _ = _submit_login(
        session, fh.group(1), lh.group(1), cap=cap, seccode=code,
        auth=auth, challenge=True,
    )
    return ok, msg


# ========================= 签到 =========================

def check_already_signed(html):
    m = re.search(r"fx_chk_menu\s*=\s*(true|false)", html)
    if m:
        return m.group(1) == "true"
    return False


def extract_formhash(html):
    m = re.search(r"fx_checkin:checkin&formhash=([a-f0-9]+)&([a-f0-9]+)", html)
    if m:
        return m.group(1), m.group(2)
    return None, None


def do_checkin(session, formhash, fx_formhash):
    url = (
        f"{BASE_URL}/plugin.php?id=fx_checkin:checkin"
        f"&formhash={formhash}&{fx_formhash}&inajax=1"
    )
    headers = {"Referer": FORUM_URL, "X-Requested-With": "XMLHttpRequest"}
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = session.get(url, timeout=TIMEOUT, headers=headers)
            return get_page_text(resp)
        except requests.RequestException as e:
            print(f"  [签到] 第 {attempt}/{MAX_RETRIES} 次请求失败: {e}")
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)
    return None


def parse_result(text):
    if text is None:
        return False, "网络请求失败"
    body = re.sub(r"<script\b[^>]*>.*?</script>", " ", text, flags=re.DOTALL | re.I)
    cdata = re.search(r"<!\[CDATA\[(.*?)\]\]>", body, re.DOTALL)
    content = cdata.group(1) if cdata else body
    clean = re.sub(r"<[^>]+>", " ", content)
    clean = re.sub(r"\s+", " ", clean).strip()

    if "签到成功" in clean:
        rank = re.search(r"第\s*(\d+)\s*个", clean)
        if rank:
            return True, f"签到成功！今日第 {rank.group(1)} 个签到"
        return True, "签到成功！"
    if "已经签到" in clean or "已签到" in clean:
        return True, "今日已签到（重复签到）"
    if "先登录" in clean or "请登录" in clean:
        return False, "Cookie 已过期，请重新获取"
    if "补签" in clean and "成功" in clean:
        return True, "补签成功"
    return False, f"未知响应: {clean[:200]}"


# ========================= 通知 =========================

def send_notification(title, content):
    token = os.environ.get("PUSHPLUS_TOKEN", "")
    if token:
        try:
            resp = requests.post(
                "http://www.pushplus.plus/send",
                json={"token": token, "title": title, "content": content, "template": "txt"},
                timeout=10,
            )
            print(f"  [PushPlus] {resp.json().get('msg', 'unknown')}")
        except Exception as e:
            print(f"  [PushPlus] 发送失败: {e}")

    key = os.environ.get("SERVERCHAN_KEY", "")
    if key:
        try:
            resp = requests.post(
                f"https://sctapi.ftqq.com/{key}.send",
                data={"title": title, "desp": content},
                timeout=10,
            )
            print(f"  [Server酱] {resp.json().get('message', 'unknown')}")
        except Exception as e:
            print(f"  [Server酱] 发送失败: {e}")

    if not token and not key:
        print("  (未配置推送通知)")


# ========================= 调试：解析登录页 =========================

def inspect_login():
    """仅拉取登录页并打印解析结果，用于排查（无需账号密码）。"""
    session = requests.Session()
    session.headers.update(HEADERS)
    print("=== 登录页解析结果 ===")
    html, formhash, loginhash, idhash = fetch_login_page(session)
    cap = detect_captcha(html)
    print(f"  页面长度   : {len(html)}")
    print(f"  formhash   : {formhash}")
    print(f"  loginhash  : {loginhash}")
    print(f"  需要验证码 : {cap['needed']}")
    print(f"  idhash     : {cap['idhash']}")
    print(f"  seccodehash: {cap['seccodehash']}")
    print(f"  auth 令牌  : {cap['auth'] or '(无，说明不是旧版二次挑战流程)'}")
    if cap["needed"]:
        img = fetch_captcha_image(session, cap["idhash"])
        if img:
            print(f"  验证码图片 : {len(img)} 字节，魔数 {img[:4]!r}")
            ocr = get_ocr()
            if ocr:
                code = (ocr.classification(img) or "").strip()
                print(f"  OCR 识别   : {code}")
                print(f"  预校验     : {check_captcha_code(session, cap['idhash'], code)}")
        else:
            print("  验证码图片 : 拉取失败")
    print("======================")


def mark_refreshed():
    """重新登录成功并已写盘时，向 GitHub Actions 输出 refreshed=true。"""
    p = os.environ.get("GITHUB_OUTPUT")
    if p:
        try:
            with open(p, "a") as f:
                f.write("refreshed=true\n")
        except OSError:
            pass


# ========================= 主流程 =========================

def main():
    parser = argparse.ArgumentParser(description="福利吧论坛自动签到")
    parser.add_argument("--username", default=os.environ.get("FORUM_USERNAME", ""))
    parser.add_argument("--password", default=os.environ.get("FORUM_PASSWORD", ""))
    parser.add_argument("--cookie", default=os.environ.get("FORUM_COOKIE", ""),
                        help="直接传入 Cookie 字符串")
    parser.add_argument("--cookie-file", default=os.environ.get("COOKIE_FILE", "cookies.json"),
                        help="Cookie 缓存文件路径（默认 cookies.json）")
    parser.add_argument("--no-save", action="store_true", help="不保存 Cookie")
    parser.add_argument("--mode", default="万能福利吧签到",
                        help="签到模式标签(万能福利吧签到/万能福利吧补签)")
    parser.add_argument("--inspect", action="store_true",
                        help="仅解析登录页并打印结果后退出")
    parser.add_argument("--force-login", action="store_true",
                        help="忽略本地 Cookie，强制走账号密码登录")
    args = parser.parse_args()

    if args.inspect:
        inspect_login()
        return

    now = get_cst_time()
    print("=" * 50)
    print("  福利吧论坛自动签到")
    print(f"  模式: {args.mode}   时间: {now}")
    print("=" * 50)

    session = requests.Session()
    session.headers.update(HEADERS)

    html = None
    # 1) 尝试用缓存/Cookie 直接登录
    if not args.force_login and load_cookies(session, args.cookie, args.cookie_file):
        print("[1] 已载入 Cookie，校验登录态 ...")
        logged, html = verify_login(session)
        if logged:
            print("  -> Cookie 有效，直接签到")
        else:
            print("  -> Cookie 已过期")
            html = None
    else:
        print("[1] 未找到可用 Cookie" if not args.force_login else "[1] 已跳过 Cookie（--force-login）")

    # 2) Cookie 不可用 -> 账号密码登录
    if html is None:
        if not (args.username and args.password):
            msg = "Cookie 无效，且未提供账号密码(FORUM_USERNAME/FORUM_PASSWORD)"
            print(f"[FAIL] {msg}")
            send_notification("[签到失败] 需登录", f"时间:{now}\n错误:{msg}")
            sys.exit(1)
        print("[2] 使用账号密码登录 ...")
        # 关键：登录前清掉本地载入的旧 cookie。
        # 旧 cookie（尤其 auth/saltkey/sid）会让服务器把本次请求仍归到"上一个
        # 已失效会话"，即使登录成功页返回了，后续请求带着旧 auth 仍被判游客。
        # 登录流程本身会重新拿到全套 cookie，所以清空是安全的。
        purge_stale_cookies(session)
        ok, msg = do_login(session, args.username, args.password)

        # 兜底：若登录仍失败，用一个全新 session 再试一次（排除 session 状态污染）
        if not ok and "次数过多" not in msg:
            print(f"  [登录] 首次失败（{msg}），换全新会话重试一次 ...")
            session = requests.Session()
            session.headers.update(HEADERS)
            ok, msg = do_login(session, args.username, args.password)

        if not ok:
            print(f"[FAIL] 登录失败: {msg}")
            send_notification("[签到失败] 登录失败", f"时间:{now}\n错误:{msg}")
            sys.exit(1)
        print(f"  -> {msg}")
        if not args.no_save:
            save_cookies(session, args.cookie_file)
            mark_refreshed()
        logged, html = verify_login(session)
        if not logged:
            print("[FAIL] 登录后首页校验未通过")
            send_notification("[签到失败] 登录校验", f"时间:{now}\n错误:登录后首页 discuz_uid 仍为 0")
            sys.exit(1)

    # 3) 签到
    print("[3] 检查签到状态 ...")
    if check_already_signed(html):
        print("[OK] 今日已签到，无需重复操作")
        send_notification(f"[签到成功] {args.mode}", f"时间:{now}\n状态:今日已签到")
        sys.exit(0)
    print("  -> 今日尚未签到，执行签到 ...")

    formhash, fx_formhash = extract_formhash(html)
    if not formhash:
        msg = "无法提取 formhash，页面结构可能已变化"
        print(f"[FAIL] {msg}")
        send_notification(f"[签到失败] {args.mode}", f"时间:{now}\n错误:{msg}")
        sys.exit(1)

    text = do_checkin(session, formhash, fx_formhash)
    success, message = parse_result(text)
    if success:
        print(f"[OK] {message}")
        send_notification(f"[签到成功] {args.mode}", f"时间:{now}\n结果:{message}")
    else:
        print(f"[FAIL] {message}")
        send_notification(f"[签到失败] {args.mode}", f"时间:{now}\n结果:{message}")
        sys.exit(1)


if __name__ == "__main__":
    main()
