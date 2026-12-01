#!/usr/bin/env python3

import os
import sys
import base64
import json
import time
import subprocess
import requests
import traceback
import html
from datetime import datetime, timezone, timedelta
from playwright.sync_api import sync_playwright

# ---------- 环境变量配置 ----------
USER_ID      = os.getenv("USER_ID") or ""
SESSION      = os.getenv("SESSION") or ""
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN") or ""
TG_CHAT_ID   = os.getenv("TG_CHAT_ID") or ""
PROXY_SERVER = os.getenv("PROXY_SERVER") or ""  # 🔧 可选：http://127.0.0.1:1081

SITE_URL = "https://anyrouter.top"
SESSION_TTL_DAYS = 30
SESSION_THRESHOLD_DAYS = 3
QUOTA_PER_DOLLAR = 500000
WAF_COOKIE_NAMES = ["acw_tc", "cdn_sec_tc", "acw_sc__v2"]

# 🔧 用容器收集服务端可能下发的新 session
NEW_SESSION_HOLDER = {"value": None}

UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
)


# ---------- 工具函数 ----------
def log(level: str, msg: str):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{level}] {msg}", flush=True)


def decode_session_timestamp(session_value: str):
    if not session_value:
        return None

    parts = session_value.split("|")
    if parts and parts[0].strip().isdigit():
        return int(parts[0].strip())

    if "%7C" in session_value or "%7c" in session_value:
        decoded_url = session_value.replace("%7C", "|").replace("%7c", "|")
        parts = decoded_url.split("|")
        if parts and parts[0].strip().isdigit():
            return int(parts[0].strip())

    try:
        padded = session_value + "=" * (4 - len(session_value) % 4) if len(session_value) % 4 else session_value
        try:
            decoded = base64.urlsafe_b64decode(padded)
        except Exception:
            decoded = base64.b64decode(padded)
        decoded_str = decoded.decode("utf-8", errors="ignore")
        parts = decoded_str.split("|")
        if parts and parts[0].strip().isdigit():
            return int(parts[0].strip())
    except Exception:
        pass

    return None


def check_session_expiry(session_value: str):
    timestamp = decode_session_timestamp(session_value)
    # 🔧 修复：None 才代表解码失败，0 也是合法值
    if timestamp is None:
        log("WARN", "无法解码 Session 时间戳，跳过期检查")
        return None, False

    created_time = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    expiry_time = created_time + timedelta(days=SESSION_TTL_DAYS)
    now = datetime.now(tz=timezone.utc)

    remaining = expiry_time - now
    remaining_days = remaining.total_seconds() / 86400

    created_local = created_time.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    expiry_local = expiry_time.astimezone().strftime("%Y-%m-%d %H:%M:%S")

    log("INFO", f"Session 创建时间: {created_local}")
    log("INFO", f"Session 过期时间: {expiry_local}（按 {SESSION_TTL_DAYS} 天假设）")
    log("INFO", f"剩余有效时间: {remaining_days:.2f} 天")

    need_update = remaining_days < SESSION_THRESHOLD_DAYS
    if need_update:
        log("WARN", f"Session 剩余 {remaining_days:.2f} 天 < {SESSION_THRESHOLD_DAYS} 天")

    return remaining_days, need_update


def update_github_secret(secret_name: str, new_value: str) -> bool:
    if not new_value:
        log("WARN", f"跳过更新 {secret_name}：新值为空")
        return False

    masked = new_value[:4] + "..." + new_value[-4:] if len(new_value) > 8 else "***"
    log("INFO", f"🔄 更新 Secret: {secret_name} (新值: {masked})")

    try:
        proc = subprocess.run(
            ["gh", "secret", "set", secret_name, "--body", new_value],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if proc.returncode == 0:
            log("INFO", f"✅ {secret_name} 更新成功")
            return True
        log("ERROR", f"更新失败: {proc.stderr.strip()}")
        return False
    except Exception as e:
        log("ERROR", f"异常: {e}")
        return False


def send_telegram(message: str) -> bool:
    if not TG_BOT_TOKEN or not TG_CHAT_ID:
        log("WARN", "Telegram 配置不完整，跳过发送")
        print(f"--- 消息内容 ---\n{message}\n---------------")
        return False

    try:
        url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
        data = {
            "chat_id": TG_CHAT_ID,
            "text": message,
            "parse_mode": "HTML",
        }
        # 🔧 Telegram API 不经过代理更稳（若代理可用也会自动走 session.proxies，
        #    这里直接用 requests 顶层调用，会读取 HTTP_PROXY 环境变量；
        #    GitHub Actions 里已把 NO_PROXY 排除 telegram? 没有，故保险起见用独立 session）
        s = requests.Session()
        if PROXY_SERVER:
            s.proxies.update({"http": PROXY_SERVER, "https": PROXY_SERVER})
        resp = s.post(url, json=data, timeout=30)
        resp.raise_for_status()
        log("INFO", "Telegram 消息发送成功")
        return True
    except Exception as e:
        log("ERROR", f"Telegram 发送失败: {e}")
        return False


# ---------- WAF Cookie 获取 ----------
def get_waf_cookies() -> dict:
    log("INFO", f"使用浏览器获取 WAF Cookie（访问 {SITE_URL}/login）...")

    waf_cookies = {}

    launch_kwargs = {
        "headless": True,
        "args": [
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ],
    }
    # 🔧 浏览器也走代理，保证 WAF 挑战 IP 与 API 请求 IP 一致
    if PROXY_SERVER:
        launch_kwargs["proxy"] = {"server": PROXY_SERVER}
        log("INFO", f"浏览器使用代理: {PROXY_SERVER}")

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)

        context = browser.new_context(
            viewport={"width": 1280, "height": 720},
            user_agent=UA,
        )

        page = context.new_page()

        try:
            page.goto(f"{SITE_URL}/login", wait_until="domcontentloaded", timeout=30000)
        except Exception as e:
            log("WARN", f"访问登录页面失败: {e}")

        page.wait_for_timeout(3000)

        cookies = context.cookies()
        for cookie in cookies:
            name = cookie.get("name")
            value = cookie.get("value")
            if name in WAF_COOKIE_NAMES and value:
                waf_cookies[name] = value

        browser.close()

    if waf_cookies:
        log("INFO", f"获取到 {len(waf_cookies)} 个 WAF Cookie: {list(waf_cookies.keys())}")
    else:
        log("WARN", "未获取到 WAF Cookie")

    return waf_cookies


# ---------- API 调用 ----------
def build_headers() -> dict:
    return {
        "User-Agent": UA,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        # 🔧 删除 Accept-Encoding 硬编码，交给 requests 自己协商
        "Referer": SITE_URL,
        "Origin": SITE_URL,
        "Connection": "keep-alive",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "new-api-user": USER_ID,
    }


def _capture_new_session(resp: requests.Response):
    """🔧 从响应的 Set-Cookie 中提取新的 session 值（如果服务端刷新了）"""
    try:
        for c in resp.cookies:
            if c.name == "session" and c.value and c.value != SESSION:
                NEW_SESSION_HOLDER["value"] = c.value
                log("INFO", "服务端下发了新的 session Cookie")
                return
    except Exception:
        pass


def get_user_info(session: requests.Session, headers: dict):
    url = f"{SITE_URL}/api/user/self"
    try:
        resp = session.get(url, headers=headers, timeout=30)
        _capture_new_session(resp)

        if resp.status_code == 200:
            data = resp.json()
            if data.get("success"):
                user_data = data.get("data", {})
                return {
                    "quota": user_data.get("quota", 0),
                    "used_quota": user_data.get("used_quota", 0),
                    "username": user_data.get("username", ""),
                    "id": user_data.get("id", 0),
                    "raw": user_data,
                }
            else:
                log("WARN", f"API 返回非成功: {data}")
        else:
            log("WARN", f"API HTTP {resp.status_code}: {resp.text[:200]}")
    except Exception as e:
        log("WARN", f"获取用户信息失败: {e}")

    return None


def do_check_in(session: requests.Session, headers: dict) -> bool:
    url = f"{SITE_URL}/api/user/sign_in"

    checkin_headers = headers.copy()
    checkin_headers["Content-Type"] = "application/json"
    checkin_headers["X-Requested-With"] = "XMLHttpRequest"

    try:
        resp = session.post(url, headers=checkin_headers, timeout=30)
        _capture_new_session(resp)
        log("INFO", f"签到接口响应: HTTP {resp.status_code}")

        if resp.status_code == 200:
            try:
                result = resp.json()
                if result.get("ret") == 1 or result.get("code") == 0 or result.get("success"):
                    log("INFO", "✅ 签到成功！")
                    return True
                error_msg = result.get("msg", result.get("message", "Unknown error"))
                already_keywords = ["已经签到", "已签到", "重复签到", "already checked", "already signed"]
                if any(kw in str(error_msg).lower() for kw in already_keywords):
                    log("INFO", "今日已签到过")
                    return True
                log("WARN", f"签到失败: {error_msg}")
                return False
            except json.JSONDecodeError:
                if "success" in resp.text.lower():
                    log("INFO", "✅ 签到成功！")
                    return True
                log("WARN", f"签到响应格式异常: {resp.text[:200]}")
                return False
        else:
            log("WARN", f"签到失败: HTTP {resp.status_code}: {resp.text[:200]}")
            return False
    except Exception as e:
        log("ERROR", f"签到请求异常: {e}")
        return False


def format_balance(quota) -> str:
    if quota is None:
        return "N/A"
    balance = quota / QUOTA_PER_DOLLAR
    if balance == int(balance):
        return f"{int(balance)}$"
    return f"{balance:.2f}$"


# ---------- 主流程 ----------
def run_checkin():
    beijing_tz = timezone(timedelta(hours=8))
    now_str = datetime.now(beijing_tz).strftime("%Y-%m-%d %H:%M:%S")

    log("INFO", "=" * 50)
    log("INFO", "Anyrouter 领币脚本启动")
    log("INFO", f"时间: {now_str}")
    log("INFO", f"用户 ID: {USER_ID or '(未设置)'}")
    log("INFO", "=" * 50)

    # 🔧 两个必填项都校验
    if not USER_ID:
        log("ERROR", "USER_ID 未配置，请设置 USER_ID 环境变量")
        sys.exit(1)
    if not SESSION:
        log("ERROR", "SESSION 未配置，请设置 SESSION 环境变量")
        sys.exit(1)

    # ---------- Step 1: 获取 WAF Cookie ----------
    waf_cookies = get_waf_cookies()

    # ---------- Step 2: 构建 HTTP Session ----------
    session = requests.Session()

    # 🔧 走代理
    if PROXY_SERVER:
        session.proxies.update({"http": PROXY_SERVER, "https": PROXY_SERVER})
        log("INFO", f"HTTP 请求使用代理: {PROXY_SERVER}")

    all_cookies = {}
    all_cookies.update(waf_cookies)
    all_cookies["session"] = SESSION
    all_cookies["user_id"] = USER_ID

    for name, value in all_cookies.items():
        session.cookies.set(name, value, domain="anyrouter.top", path="/")

    log("INFO", f"已设置 {len(all_cookies)} 个 Cookie: {list(all_cookies.keys())}")

    headers = build_headers()

    # ---------- Step 3: 验证登录状态 ----------
    log("INFO", "通过 API 验证登录状态...")
    user_info_1 = get_user_info(session, headers)

    if not user_info_1:
        log("ERROR", "API 验证失败，Session 可能已过期或被 WAF 拦截")
        send_telegram(
            f"❌ <b>Anyrouter 登录失败</b>\n"
            f"👤 账户: {html.escape(USER_ID)}\n"
            f"⏱️ 时间: {now_str}\n"
            f"📝 原因: Session 失效或被 WAF 拦截，请更新 SESSION\n"
            f"🔗 {SITE_URL}"
        )
        sys.exit(1)

    log("INFO", "✅ 登录成功！（API 验证通过）")
    username = user_info_1.get("username", "")
    log("INFO", f"用户名: {username}")

    first_balance = format_balance(user_info_1.get("quota", 0))
    log("INFO", f"初始余额: {first_balance}")
    log("INFO", f"API Quota: {user_info_1.get('quota')}, Used: {user_info_1.get('used_quota')}")

    # ---------- Step 4: 签到 ----------
    log("INFO", "执行签到领币...")
    checkin_success = do_check_in(session, headers)

    # ---------- Step 5: 等待后重新获取余额 ----------
    log("INFO", "等待 3 秒后重新获取余额...")
    time.sleep(3)

    user_info_2 = get_user_info(session, headers)
    second_balance = format_balance(user_info_2.get("quota", 0)) if user_info_2 else "N/A"
    log("INFO", f"刷新后余额: {second_balance}")
    if user_info_2:
        log("INFO", f"API Quota: {user_info_2.get('quota')}, Used: {user_info_2.get('used_quota')}")

    # ---------- Step 6: 余额变化 ----------
    balance_changed = first_balance != second_balance
    if balance_changed:
        log("INFO", f"✅ 余额发生变化: {first_balance} → {second_balance}")
    else:
        log("INFO", f"余额未变化: {first_balance}")

    # ---------- Step 7: Session 有效期 ----------
    remaining_days, need_update = check_session_expiry(SESSION)

    # ---------- Step 8: 诚实版 Session 更新 ----------
    # 🔧 不再把旧值写回旧值。只做两件事：
    #    1) 如果服务端这次下发了新 session → 更新 Secret
    #    2) 否则明确提示用户手动更新
    session_status = ""
    new_session = NEW_SESSION_HOLDER["value"]

    if new_session and new_session != SESSION:
        log("INFO", "尝试将服务端下发的新 session 写入 GitHub Secret...")
        ok = update_github_secret("SESSION", new_session)
        if ok:
            session_status = "✅ Session 已自动刷新并更新 Secret"
        else:
            session_status = "⚠️ Session 已刷新，但 Secret 更新失败，请手动更新"
    elif need_update:
        session_status = (
            f"⚠️ Session 剩余 {remaining_days:.1f} 天，服务端未下发新 Cookie，"
            f"请手动重新登录更新"
        )
    else:
        if remaining_days is not None:
            session_status = f"✅ Session 有效（剩余 {remaining_days:.1f} 天）"
        else:
            session_status = "⚠️ Session 有效期未知"

    # ---------- Step 9: Telegram 通知 ----------
    # 🔧 拼接通顺 + HTML 转义 + 明确换行
    message = (
        f"🎁 <b>Anyrouter 签到通知</b>\n\n"
        f"👤 账户: <code>{html.escape(USER_ID)}</code>\n"
        f"🏷️ 用户名: {html.escape(username) or '(未知)'}\n"
        f"💰 签到前余额: {first_balance}\n"
        f"💰 当前余额: {second_balance}\n"
        f"📅 签到结果: {'✅ 成功' if checkin_success else '⚠️ 请查看日志'}\n"
        f"⏱️ 时间: {now_str}\n"
        f"📋 {html.escape(session_status)}\n"
        f"🔗 {SITE_URL}"
    )

    send_telegram(message)
    log("INFO", "=== 脚本执行完毕 ===")


def main():
    try:
        run_checkin()
    except KeyboardInterrupt:
        log("WARN", "用户中断")
        sys.exit(130)
    except Exception as e:
        error_msg = f"{type(e).__name__}: {e}"
        log("ERROR", f"脚本执行出错: {error_msg}")
        log("ERROR", traceback.format_exc())
        beijing_tz = timezone(timedelta(hours=8))
        send_telegram(
            f"❌ <b>Anyrouter 脚本异常</b>\n"
            f"👤 账户: {html.escape(USER_ID)}\n"
            f"⏱️ 时间: {datetime.now(beijing_tz).strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"📝 错误: <code>{html.escape(error_msg)}</code>\n"
            f"🔗 {SITE_URL}"
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
