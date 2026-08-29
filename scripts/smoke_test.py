# -*- coding: utf-8 -*-
"""
用户中心端到端冒烟测试（纯 Python 标准库，无第三方依赖）。

前置条件：
  1. MySQL(3306) 与 Redis(6379) 已启动，应用已在 8080 端口运行；
  2. 环境变量 ADMIN_INITIAL_PASSWORD 与启动应用时一致（默认 Admin#2026）。

覆盖：OIDC 发现 / JWKS / 管理员登录 / OAuth 应用创建（含幂等重放）/
授权码+PKCE 全流程（同意页）/ 设备授权流 / client_credentials /
refresh_token / 自助注册与密码策略 / 用户管理 / TOTP 启停与恢复码 /
找回密码防枚举 / 登录防爆破锁定 / 审计日志。

用法：python scripts/smoke_test.py [BASE_URL]
"""
import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"
ADMIN_PASSWORD = os.environ.get("ADMIN_INITIAL_PASSWORD", "Admin#2026")

PASSED = []


class NoRedirect(urllib.request.HTTPRedirectHandler):

    def redirect_request(self, *args):
        return None


class Client:
    """带 Cookie/CSRF 的轻量 HTTP 客户端。"""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect())

    def request(self, method, path, json_body=None, form_pairs=None, headers=None):
        h = dict(headers or {})
        data = None
        if json_body is not None:
            data = json.dumps(json_body).encode()
            h.setdefault("Content-Type", "application/json")
        elif form_pairs is not None:
            data = urllib.parse.urlencode(form_pairs).encode()
            h.setdefault("Content-Type", "application/x-www-form-urlencoded")
        url = path if path.startswith("http") else BASE + path
        req = urllib.request.Request(url, data=data, headers=h, method=method)
        try:
            resp = self.opener.open(req)
            return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def csrf(self):
        s, _, b = self.request("GET", "/api/v1/csrf")
        return json.loads(b)["token"]

    def login(self, username, password):
        return self.request("POST", "/api/v1/session",
                            {"username": username, "password": password},
                            headers={"X-XSRF-TOKEN": self.csrf()})[0]

    def admin(self, method, path, json_body=None, form_pairs=None, extra=None):
        return self.request(method, path, json_body, form_pairs,
                            {**(extra or {}), "X-XSRF-TOKEN": self.csrf()})


def check(name, condition, detail=""):
    status = "PASS" if condition else "FAIL"
    print(f"  [{status}] {name}" + (f"  ({detail})" if detail and not condition else ""))
    if not condition:
        raise SystemExit(f"冒烟测试失败：{name} {detail}")
    PASSED.append(name)


def totp_now(secret_b32):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    counter = struct.pack(">Q", int(time.time()) // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


def main():
    print(f"== 用户中心冒烟测试 @ {BASE} ==")

    # 1. OIDC 发现与 JWKS
    s, _, b = Client().request("GET", "/.well-known/openid-configuration")
    discovery = json.loads(b)
    check("OIDC 发现端点", s == 200 and discovery["issuer"].startswith("http"))
    check("grant_types 含设备流",
          "urn:ietf:params:oauth:grant-type:device_code" in discovery["grant_types_supported"])
    s, _, b = Client().request("GET", discovery["jwks_uri"])
    check("JWKS 端点", s == 200 and json.loads(b)["keys"])

    # 1b. 人机验证探测（默认 NONE）
    probe = Client()
    s, _, b = probe.request("GET", "/api/v1/captcha/config")
    cfg = json.loads(b)
    check("人机验证配置端点", s == 200 and cfg["provider"] == "NONE" and cfg["loginMode"] in
          ("never", "on-failure", "always"))
    s, _, b = probe.request("GET", "/api/v1/captcha/challenge")
    check("人机验证挑战端点(NONE)", s == 200 and json.loads(b)["provider"] == "NONE")

    # 2. 管理员登录
    admin = Client()
    check("管理员 API 登录", admin.login("admin", ADMIN_PASSWORD) == 201)

    # 3. 创建 OAuth 应用 + 幂等重放
    key = f"smoke-{int(time.time())}"
    body = {"name": "Smoke App", "publicClient": False,
            "grantTypes": ["authorization_code", "refresh_token", "client_credentials", "device_code"],
            "redirectUris": ["http://localhost:9000/callback"],
            "scopes": ["openid", "profile", "email"]}
    s1, _, b1 = admin.admin("POST", "/api/v1/admin/clients", body, extra={"Idempotency-Key": key})
    created = json.loads(b1)
    client_id = created["view"]["clientId"]
    client_secret = created["clientSecret"]
    s2, h2, _ = admin.admin("POST", "/api/v1/admin/clients", body, extra={"Idempotency-Key": key})
    check("创建 OAuth 应用", s1 == 201 and client_id)
    check("幂等重放", s2 == 201 and h2.get("X-Idempotent-Replayed") == "true")

    basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()

    # 4. 授权码 + PKCE（首次需同意，之后直接发码）
    verifier = base64.urlsafe_b64encode(os.urandom(48)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = urllib.parse.urlencode({
        "response_type": "code", "client_id": client_id, "scope": "openid profile email",
        "state": "smoke", "redirect_uri": "http://localhost:9000/callback",
        "code_challenge": challenge, "code_challenge_method": "S256"})
    s, h, _ = admin.request("GET", "/oauth2/authorize?" + q)
    loc = h.get("Location", "")
    if "consent" in loc:
        state = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["state"][0]
        csrf = [c.value for c in admin.jar if c.name == "XSRF-TOKEN"][0]
        s, h, _ = admin.request("POST", "/oauth2/authorize", form_pairs=[
            ("client_id", client_id), ("state", state), ("_csrf", csrf),
            ("scope", "openid"), ("scope", "profile"), ("scope", "email")])
        loc = h.get("Location", "")
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
    s, _, b = Client().request("POST", "/oauth2/token", form_pairs=[
        ("grant_type", "authorization_code"), ("code", code),
        ("redirect_uri", "http://localhost:9000/callback"), ("code_verifier", verifier)],
        headers={"Authorization": "Basic " + basic})
    tokens = json.loads(b)
    check("授权码+PKCE 换取令牌", s == 200 and tokens.get("access_token", "").count(".") == 2)
    check("签发 id_token 与 refresh_token",
          bool(tokens.get("id_token")) and bool(tokens.get("refresh_token")))
    s, _, b = Client().request("GET", "/userinfo",
                               headers={"Authorization": "Bearer " + tokens["access_token"]})
    check("UserInfo 端点", s == 200 and json.loads(b).get("sub") == "admin")

    # 5. refresh_token
    s, _, b = Client().request("POST", "/oauth2/token", form_pairs=[
        ("grant_type", "refresh_token"), ("refresh_token", tokens["refresh_token"])],
        headers={"Authorization": "Basic " + basic})
    check("refresh_token 轮换", s == 200 and json.loads(b).get("access_token"))

    # 6. client_credentials
    s, _, b = Client().request("POST", "/oauth2/token", form_pairs=[
        ("grant_type", "client_credentials")], headers={"Authorization": "Basic " + basic})
    check("client_credentials", s == 200 and json.loads(b).get("access_token"))

    # 7. 设备授权流
    s, _, b = Client().request("POST", "/oauth2/device_authorization",
                               form_pairs=[("client_id", client_id)],
                               headers={"Authorization": "Basic " + basic})
    dev = json.loads(b)
    check("设备授权端点", s == 200 and dev.get("user_code"))
    csrf = [c.value for c in admin.jar if c.name == "XSRF-TOKEN"][0]
    admin.request("POST", "/oauth2/device_verification",
                  form_pairs=[("user_code", dev["user_code"]), ("_csrf", csrf)])
    granted = None
    for _ in range(12):
        s, _, b = Client().request("POST", "/oauth2/token", form_pairs=[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", dev["device_code"])], headers={"Authorization": "Basic " + basic})
        granted = json.loads(b)
        if s == 200:
            break
        if granted.get("error") not in ("authorization_pending", "slow_down"):
            break
        time.sleep(2)
    check("设备流轮询换取令牌", s == 200 and granted.get("access_token"))

    # 8. 自助注册与密码策略
    anon = Client()
    user = f"smoke{int(time.time()) % 1000000}"
    s, h, b = anon.request("POST", "/api/v1/registrations",
                           {"username": user, "email": user + "@example.com",
                            "password": "SmokePass#2026"},
                           headers={"X-XSRF-TOKEN": anon.csrf()})
    check("自助注册", s == 201 and h.get("Location", "").startswith("/api/v1/users/"))
    s, _, _ = anon.request("POST", "/api/v1/registrations",
                           {"username": user + "x", "email": "x@example.com", "password": "123"},
                           headers={"X-XSRF-TOKEN": anon.csrf()})
    check("弱密码拒绝(400)", s == 400)
    s, _, _ = anon.request("POST", "/api/v1/registrations",
                           {"username": user, "email": "y@example.com", "password": "SmokePass#2026"},
                           headers={"X-XSRF-TOKEN": anon.csrf()})
    check("重复用户名冲突(409)", s == 409)

    # 9. 用户管理
    s, _, b = admin.admin("GET", f"/api/v1/admin/users?keyword={user}&page=0&size=10")
    uid = json.loads(b)["content"][0]["id"]
    check("用户检索", s == 200)
    check("锁定用户", admin.admin("PUT", f"/api/v1/admin/users/{uid}/status",
                                  {"status": "LOCKED"})[0] == 204)
    check("解锁用户", admin.admin("PUT", f"/api/v1/admin/users/{uid}/status",
                                  {"status": "ACTIVE"})[0] == 204)

    # 10. 新用户登录 + TOTP
    user_client = Client()
    check("新用户登录", user_client.login(user, "SmokePass#2026") == 201)
    s, _, b = user_client.admin("POST", "/api/v1/me/totp/secret", {"password": "SmokePass#2026"})
    secret = json.loads(b)["secret"]
    s, _, b = user_client.admin("PUT", "/api/v1/me/totp", {"code": totp_now(secret)})
    recovery = json.loads(b)
    check("TOTP 启用与恢复码", s == 201 and len(recovery) == 10)
    s, _, _ = user_client.admin("DELETE", "/api/v1/me/totp",
                                {"password": "SmokePass#2026", "code": totp_now(secret)})
    check("TOTP 停用(204)", s == 204)

    # 11. 找回密码防枚举（响应恒定）
    s1, _, _ = anon.request("POST", "/api/v1/password-reset-requests",
                            {"email": user + "@example.com"},
                            headers={"X-XSRF-TOKEN": anon.csrf()})
    s2, _, _ = anon.request("POST", "/api/v1/password-reset-requests",
                            {"email": "ghost@example.com"},
                            headers={"X-XSRF-TOKEN": anon.csrf()})
    check("找回密码防枚举", s1 == s2 == 202)

    # 12. 登录防爆破锁定
    brute = Client()
    for _ in range(5):
        brute.login(user, "WrongPass#1")
    check("连续失败触发锁定(423)", brute.login(user, "SmokePass#2026") == 423)

    # 13. 审计日志
    s, _, b = admin.admin("GET", "/api/v1/admin/audit-logs?event=LOGIN_FAILURE&page=0&size=5")
    check("审计日志查询", s == 200 and json.loads(b)["totalElements"] >= 5)

    # 14. 登出
    check("登出(204)", admin.admin("DELETE", "/api/v1/session")[0] == 204)

    print(f"\n== 全部 {len(PASSED)} 项冒烟测试通过 ==")


if __name__ == "__main__":
    main()
