# UserSystem 接口文档（v1）

> 供前端（管理后台 / 个人中心 SPA）对接使用。所有业务接口均为 RESTful JSON，
> 浏览器流程（登录页、授权同意、设备验证、第三方登录跳转）为服务端渲染页面 + 302 重定向，见第 11 节。

- Base URL：`http://localhost:8080`（生产以部署域名为准）
- 文档目录：[1. 通用约定](#1-通用约定) · [2. 接入清单](#2-前端接入清单) · [3. 会话与认证](#3-会话与认证) · [3.6 人机验证](#36-人机验证captcha) · [4. 注册](#4-自助注册) · [5. 找回密码](#5-找回密码) · [6. 当前用户](#6-当前用户-apiapiv1me) · [7. TOTP](#7-两步验证totp) · [8. 第三方登录](#8-第三方登录) · [9. 管理端-用户](#9-管理端用户) · [10. 管理端-OAuth 应用](#10-管理端oauth-应用) · [11. 管理端-其他](#11-管理端其他) · [12. OAuth/OIDC 流程](#12-oauthoidc-流程浏览器向) · [13. 附录](#13-附录)

---

## 1. 通用约定

### 1.1 认证方式

业务接口使用 **Session Cookie** 认证：登录成功后服务端通过 `SESSION` Cookie（HttpOnly）维持会话，
前端请求时必须携带 Cookie（浏览器自动；axios/fetch 需 `withCredentials: true`）。

### 1.2 CSRF（重要）

所有非 GET 请求（POST/PUT/DELETE）必须携带 CSRF 令牌，流程：

```
GET /api/v1/csrf
→ Set-Cookie: XSRF-TOKEN=<token>
→ 200 {"token":"<token>","headerName":"X-XSRF-TOKEN","parameterName":"_csrf"}

后续每个写请求：请求头 X-XSRF-TOKEN: <token>
```

> 注意：会话过期或重新登录后请重新获取；token 与 Cookie 一一对应，读取 `XSRF-TOKEN` Cookie 亦可。

### 1.3 幂等（Idempotency-Key）

创建类 `POST`（注册、管理员建用户/建应用、发验证码、找回密码请求）支持可选请求头：

```
Idempotency-Key: <客户端生成的唯一字符串（≤200 字符）>
```

- 网络超时后用同一 Key 重放同一请求体 → 返回首次响应，响应头 `X-Idempotent-Replayed: true`
- 同 Key 不同请求体 → `409 Conflict`
- 快照保留 24 小时
- client secret 重置（`POST .../secrets`）**不支持幂等**（每次生成新密钥），请勿重试

### 1.4 统一错误格式（RFC 7807 ProblemDetail）

```json
{
  "type": "about:blank",
  "title": "Conflict",
  "status": 409,
  "detail": "用户名已被占用",
  "instance": "/api/v1/registrations"
}
```

参数校验失败（400）额外携带字段级错误：

```json
{ "title": "Bad Request", "status": 400, "detail": "参数校验失败",
  "errors": { "password": "长度至少 8 位", "username": "仅允许字母、数字、点、下划线和连字符" } }
```

常用状态码：`400` 参数/业务校验失败 · `401` 未登录 · `403` 无权限/账号禁用 · `404` 资源不存在 ·
`409` 冲突 · `423` 账号/操作被锁定 · `429` 请求过于频繁 · `500` 服务内部错误。

### 1.5 其他约定

- 时间字段均为 ISO-8601 UTC 字符串：`2026-08-29T07:30:00Z`
- 分页参数：`?page=0&size=20`（size 上限 100），响应体：

```json
{ "content": [ ... ], "page": 0, "size": 20, "totalElements": 35, "totalPages": 2 }
```

- 未登录访问受保护接口 → `401`（无响应体语义，见 1.4）
- CORS：前端域名跨域部署时，由管理员在 `general.cors-origins` 配置允许来源（支持凭据），
  允许的自定义请求头：`Content-Type`、`X-XSRF-TOKEN`、`Idempotency-Key`

---

## 2. 前端接入清单

1. 应用加载时 `GET /api/v1/csrf` 建立 CSRF Cookie；
2. `GET /api/v1/session` 判断登录态与角色（401 → 跳转 `/login` 或调用登录接口）；
3. 写请求统一封装：自动附加 `X-XSRF-TOKEN`，可选自动附加 `Idempotency-Key`；
4. 收到 `423/429` 时提示用户稍后重试；`401` 时清理本地状态并引导登录；
5. 管理员判断：`GET /api/v1/session` 返回的 `roles` 包含 `ADMIN`。

---

## 3. 会话与认证

### 3.1 登录（API 方式）

```
POST /api/v1/session        （无需登录，需 CSRF）
```

请求体：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| username | string | 是 | 用户名 |
| password | string | 是 | 密码 |
| captchaId / captchaAnswer / captchaToken | string | 否 | 人机验证字段（见 3.6；仅在需要时提交） |

响应：

- `201` 登录成功（无 TOTP 或未触发强制策略）

```json
{ "status": "ACTIVE" }
```

- `202` 需要两步验证（第二步见 3.2）：

```json
{ "status": "TOTP_REQUIRED" }
```

`TOTP_SETUP_REQUIRED` 表示管理员策略强制绑定 TOTP，需引导用户走浏览器页面 `/login/totp-setup`
完成绑定后重新登录（API 无法代替绑定）。

错误：`401` 用户名或密码错误 · `403` 账号已禁用 · `423` 账号临时锁定 · `429` IP 尝试过于频繁。

### 3.2 登录第二步：TOTP 验证

```
POST /api/v1/session/verification   （无需登录，需 CSRF；须存在挂起的登录会话）
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| code | string | 是 | 6 位动态码 或 备用恢复码（如 `12345-67890`） |

响应：`201 {"status":"ACTIVE"}`；
错误：`400` 验证码不正确 · `409` 无挂起的登录会话 / 尚未绑定 TOTP · `423` 尝试次数过多。

### 3.3 当前会话信息

```
GET /api/v1/session
→ 200 { "username": "admin", "userId": 1, "roles": ["USER", "ADMIN"] }
→ 401 未登录
```

### 3.4 登出

```
DELETE /api/v1/session    （需 CSRF）
→ 204
```

### 3.5 获取 CSRF 令牌

```
GET /api/v1/csrf   （公共）
→ 200 { "token": "...", "headerName": "X-XSRF-TOKEN", "parameterName": "_csrf" }
```

### 3.6 人机验证（CAPTCHA）

管理员可在系统设置中启用人机验证，提供方四种：
`NONE`（默认关闭）/ `BUILTIN`（内置图形验证码）/ `TURNSTILE`（Cloudflare）/ `RECAPTCHA`（Google）。
保护范围由 `security.captcha.actions` 配置：`login`（登录恒定要求）、`login-on-failure`（登录失败后自适应，默认开）、
`register`、`password-reset`、`email-code`（发邮箱验证码，默认开）。

**探测配置**（前端据此决定是否渲染验证码组件）：

```
GET /api/v1/captcha/config    （公共）
→ 200 { "provider": "BUILTIN", "siteKey": null,
        "actions": ["email-code", "password-reset", "register"],
        "loginMode": "on-failure" }        // never | on-failure | always
```

云端提供方（Turnstile/reCAPTCHA）时 `siteKey` 非空，前端渲染官方组件后把 token 放入请求的
`captchaToken` 字段。

**获取挑战**（内置模式）：

```
GET /api/v1/captcha/challenge    （公共；按 IP 限流 30 次/分钟）
→ 200 { "provider": "BUILTIN", "captchaId": "uuid", "image": "data:image/png;base64,...", "siteKey": null }
→ 429 获取过于频繁
```

`image` 为 PNG data URI，直接 `<img src>` 展示；验证码 4 位、大小写不敏感、
5 分钟有效（可配）且**单次有效**（无论对错，用后即作废，错误后需刷新重取）。

**提交**：受保护操作的请求体统一附加三个可选字段：

| 字段 | 内置模式 | 云端模式 |
|---|---|---|
| captchaId | 挑战返回的 ID | 不传 |
| captchaAnswer | 用户输入的 4 位字符 | 不传 |
| captchaToken | 不传 | 云端组件产生的 token |

**校验失败**返回：

```
400 { "title": "Bad Request", "status": 400, "detail": "验证码不正确", "captchaRequired": true }
```

`captchaRequired: true` 供前端识别并展示验证码组件。

**登录自适应模式**（`loginMode: "on-failure"`，默认）：无失败记录的账号登录不需要验证码；
一旦该账号或该 IP 存在未过期的登录失败记录，正确密码的登录请求会返回
`400 + captchaRequired: true`，前端此时调用 challenge 接口展示验证码后重试。
失败计数在锁定窗口（默认 15 分钟）过后自动消失。

---

## 4. 自助注册

```
POST /api/v1/registrations   （公共；受配置 general.registration.enabled 控制，需 CSRF，可带 Idempotency-Key）
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| username | string | 是 | 3–100 位，仅字母/数字/`.`/`_`/`-`，全局唯一 |
| email | string | 否 | 合法邮箱，全局唯一；配置了邮件时发送验证码 |
| password | string | 是 | 满足密码策略（长度/复杂度，见 13.3 配置项） |
| captchaId / captchaAnswer / captchaToken | string | 否 | 人机验证字段（见 3.6；`register` 在保护范围时必传） |

响应：`201`，响应头 `Location: /api/v1/users/{id}`（该详情为管理端接口）：

```json
{ "id": 6, "username": "alice", "emailVerified": false }
```

错误：`400` 校验失败/密码策略 · `409` 用户名或邮箱已占用 / 站点已关闭注册。
注册成功后邮箱验证码已异步发送（如启用邮件）；未验证用户可用"重发验证码"（6.4）。

---

## 5. 找回密码

> 防枚举：无论邮箱是否存在，`password-reset-requests` 恒定返回 `202`，前端不要根据响应区分。

### 5.1 请求重置验证码

```
POST /api/v1/password-reset-requests   （公共，需 CSRF，可带 Idempotency-Key）
{ "email": "user@example.com", "captchaId": "...", "captchaAnswer": "...", "captchaToken": "..." }
→ 202（验证码已发送到该邮箱，若账号存在且已验证；TTL 与频控见配置）
→ 400 人机验证不通过（captchaRequired: true，见 3.6）
→ 429 请求过于频繁
```

### 5.2 完成重置

```
POST /api/v1/password-resets   （公共，需 CSRF）
{ "email": "user@example.com", "code": "123456", "newPassword": "NewPass#2026" }
→ 204（成功后该用户全部会话被吊销，需重新登录）
```

错误：`400` 验证码不正确/已过期 或 新密码不符合策略（防枚举起见统一 400 文案，见 1.4）。

---

## 6. 当前用户 API（`/api/v1/me`）

所有接口需登录 + CSRF。

### 6.1 获取资料

```
GET /api/v1/me
→ 200
{
  "username": "alice",
  "email": "alice@example.com",
  "emailVerified": true,
  "phone": "13800000000",
  "displayName": "爱丽丝",
  "avatarUrl": "https://...",
  "totpEnabled": false,
  "mustChangePassword": false,        // 管理员重置密码后为 true，前端应引导改密
  "passwordExpired": false,           // 密码超过配置的有效期
  "roles": ["USER"],
  "createdAt": "2026-08-29T07:00:00Z",
  "lastLoginAt": "2026-08-29T07:31:00Z"
}
```

### 6.2 更新展示资料

```
PUT /api/v1/me
{ "phone": "13900000000", "displayName": "新昵称", "avatarUrl": "https://..." }
→ 200（返回更新后的完整资料，结构同 6.1）
```

> 仅这三个字段；邮箱变更走 6.3。字段可省略，传空字符串表示清空。

### 6.3 邮箱验证（变更 / 首次验证）

| 接口 | 说明 |
|---|---|
| `PUT /api/v1/me/email` `{"email":"new@example.com", "captchaId":"...", "captchaAnswer":"...", "captchaToken":"..."}` → `202` | 登记待验证邮箱并发送验证码（30 分钟内有效）；人机验证字段见 3.6 |
| `POST /api/v1/me/email/verification-code`，请求体可省略或 `{"captchaId":"...", "captchaAnswer":"...", "captchaToken":"..."}` → `202` | 重发验证码（针对待验证邮箱；无待验证邮箱时发送到当前邮箱）；人机验证字段见 3.6 |
| `PUT /api/v1/me/email/verification` `{"code":"123456"}` → `204` | 校验通过后邮箱正式生效并标记已验证 |

错误：`400` 账号未设置邮箱 / 验证码不正确 · `409` 邮件功能未启用 · `429` 发送过于频繁（响应 detail 含剩余秒数）。

### 6.4 修改密码

```
PUT /api/v1/me/password
{ "currentPassword": "OldPass#2026", "newPassword": "NewPass#2026" }
→ 204（成功后其他会话全部吊销，当前会话保留）
```

错误：`400` 当前密码不正确 / 新密码不符合策略（含历史密码禁重用）。

### 6.5 会话管理

```
GET /api/v1/me/sessions
→ 200 [ { "id": "b8fe2cf9-...", "creationTime": "...", "lastAccessedTime": "..." } ]

DELETE /api/v1/me/sessions/{id}   → 204（注销该会话；删除当前会话等同登出）
                                    404 会话不存在 · 403 会话不属于当前用户
```

### 6.6 第三方身份

```
GET /api/v1/me/identities
→ 200 [ { "provider": "github", "createdAt": "..." }, ... ]

DELETE /api/v1/me/identities/{provider}   → 204（解绑；404 未绑定该平台）
```

绑定走浏览器流程，见第 8 节。

---

## 7. 两步验证（TOTP）

### 7.1 状态

```
GET /api/v1/me/totp   → 200 { "enabled": false }
```

### 7.2 绑定（两步）

```
第 1 步：POST /api/v1/me/totp/secret
{ "password": "当前密码" }
→ 200 { "secret": "JBSWY3DPEHPK3PXP",           // Base32 密钥，供手动输入
        "otpauthUrl": "otpauth://totp/...",      // 可自行渲染二维码
        "qrImage": "data:image/png;base64,..." } // 现成的二维码 PNG data URI，直接 <img src>

第 2 步：PUT /api/v1/me/totp
{ "code": "123456" }                              // 用户在验证器 App 中读取的动态码
→ 201 ["00000-00000", ... ]                       // 10 个一次性备用恢复码，仅此一次展示！
```

错误：`400` 密码不正确 / 动态码不正确 / 未先获取密钥 · `423` 尝试次数过多。

### 7.3 停用 / 重置恢复码

```
DELETE /api/v1/me/totp
{ "password": "当前密码", "code": "123456 或恢复码" }
→ 204

POST /api/v1/me/totp/recovery-codes
{ "password": "当前密码", "code": "123456" }
→ 201 [ ...新的 10 个恢复码 ]（旧恢复码全部作废）
```

---

## 8. 第三方登录

已启用的平台由管理员配置（`oauth2.github.*` / `oauth2.google.*`），当前支持 **GitHub、Google**。

### 8.1 浏览器流程（302 跳转，前端只需重定向浏览器）

| 场景 | 跳转地址 |
|---|---|
| 登录页展示可用的第三方按钮 | 由 `GET /login` 页面渲染（服务端模板），或自行探测 |
| 登录/注册 | `GET /oauth2/authorization/github`（`google` 同理） |
| 已登录后绑定账号 | 同上（在已登录会话中访问即绑定，完成后跳转首页） |

回调由服务端处理（`/login/oauth2/code/{provider}`），前端无需实现。失败统一回到
`/login?error=oauth2`。

### 8.2 绑定规则

- 第三方账号已绑定其他用户 → 拒绝（登录页报错）
- 首次登录且第三方邮箱与本地已验证邮箱一致 → 自动绑定
- 首次登录且允许注册 → 自动建号（用户名 `Github_xxx` / `Google_xxx`，邮箱以平台返回为准）
- 解绑：`DELETE /api/v1/me/identities/{provider}`（6.6）

---

## 9. 管理端：用户

前缀 `/api/v1/admin`，全部要求 **ADMIN 角色** + CSRF。未登录 `401`，非管理员 `403`。

### 9.1 数据结构

```jsonc
// UserSummary（列表项）
{ "id": 2, "username": "alice", "email": "alice@example.com", "emailVerified": true,
  "displayName": "爱丽丝", "status": "ACTIVE",        // ACTIVE | DISABLED | LOCKED
  "totpEnabled": true, "roles": ["USER"],
  "createdAt": "...", "lastLoginAt": "..." }

// UserDetail（详情）= summary + 扩展
{ "summary": { ...上述结构 }, "phone": "...", "avatarUrl": "...",
  "mustChangePassword": false, "passwordChangedAt": "...", "lastLoginAt": "..." }
```

### 9.2 接口

| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/admin/users?page&size&keyword&status` | 分页检索；keyword 匹配用户名/邮箱模糊；status 可选 |
| `GET /api/v1/admin/users/{id}` | 详情（404 不存在） |
| `POST /api/v1/admin/users` | 创建（可 Idempotency-Key） |
| `PUT /api/v1/admin/users/{id}` | 更新资料与角色 |
| `PUT /api/v1/admin/users/{id}/status` | 启停/锁定（≠ACTIVE 时吊销其全部会话） |
| `POST /api/v1/admin/users/{id}/password` | 重置密码（吊销其全部会话） |
| `DELETE /api/v1/admin/users/{id}` | 删除（409 不能删自己；404 不存在） |
| `GET /api/v1/admin/roles` | 角色列表 `[{"code":"ADMIN","name":"管理员"}, ...]` |

**创建**请求体：

```json
{ "username": "bob", "email": "bob@example.com",
  "password": "可选；省略则服务端生成", "roles": ["USER"] }
```

`201` 响应（`generatedPassword` 仅在未显式指定密码时返回一次）：

```json
{ "user": { ...UserSummary }, "generatedPassword": "xK9mPqR2vT..." }
```

**更新**请求体（字段可省略）：

```json
{ "email": "new@example.com", "phone": "...", "displayName": "...", "roles": ["USER","ADMIN"] }
```

**状态**请求体：`{ "status": "DISABLED" }` → `204`

**重置密码**请求体：`{ "password": "可选；省略则生成" }` →

```json
{ "generatedPassword": "xK9mPqR2vT...", "mustChangePassword": true }
```

（显式指定密码时 `generatedPassword` 为 `""`；被重置用户的下次登录应引导改密。）

---

## 10. 管理端：OAuth 应用

前缀 `/api/v1/admin/clients`，要求 ADMIN + CSRF。

### 10.1 数据结构 ClientView

```jsonc
{
  "id": "672014b9-...",                // 内部 ID（删除/更新按 clientId 即可）
  "clientId": "y6N5TFS29ryc8jA4DeKt7nbP",
  "clientName": "演示应用",
  "description": "...",
  "enabled": true,
  "publicClient": false,               // true = 公开客户端（PKCE，无 secret）
  "requireConsent": true,              // 授权时是否需要用户同意
  "grantTypes": ["authorization_code", "refresh_token", "client_credentials", "device_code"],
  "redirectUris": ["http://localhost:9000/callback"],
  "postLogoutRedirectUris": [],
  "scopes": ["openid", "profile", "email"],
  "accessTokenTtlMinutes": 30,
  "refreshTokenTtlDays": 14,
  "deviceCodeTtlMinutes": 10,
  "clientIdIssuedAt": "...", "createdAt": "...", "createdBy": "admin"
}
```

`grantTypes` 合法值：`authorization_code` `refresh_token` `client_credentials` `device_code`。

### 10.2 接口

| 方法与路径 | 说明 |
|---|---|
| `GET /api/v1/admin/clients` | 全量列表（不分页） |
| `GET /api/v1/admin/clients/{clientId}` | 详情 |
| `POST /api/v1/admin/clients` | 创建（可 Idempotency-Key） |
| `PUT /api/v1/admin/clients/{clientId}` | 更新 |
| `PUT /api/v1/admin/clients/{clientId}/status` | 启停 `{ "enabled": false }` → 204；停用后该应用无法完成任何客户端认证 |
| `POST /api/v1/admin/clients/{clientId}/secrets` | 重置 secret → `201 {"clientSecret":"..."}`（**非幂等**，仅此一次） |
| `DELETE /api/v1/admin/clients/{clientId}` | 删除（同时清理其授权/同意记录）→ 204 |

**创建**请求体：

```json
{ "name": "演示应用",
  "description": "备注",
  "publicClient": false,
  "grantTypes": ["authorization_code", "refresh_token", "client_credentials", "device_code"],
  "redirectUris": ["https://app.example.com/callback"],
  "postLogoutRedirectUris": ["https://app.example.com"],
  "scopes": ["openid", "profile", "email"],
  "ttls": { "accessTokenMinutes": 30, "refreshTokenDays": 14, "deviceCodeMinutes": 10 } }
```

校验规则：`grantTypes` 必填且取值合法；含授权码/设备流时 `redirectUris` 必须为合法绝对地址；
`ttls` 可省略（回落到系统配置默认值）。

**创建响应** `201` + `Location: /api/v1/admin/clients/{clientId}`：

```json
{ "view": { ...ClientView },
  "clientSecret": "48位随机串" }   // 机密客户端才有；仅此一次展示，落库为哈希
```

> 公开客户端（`publicClient: true`）没有 secret，前端/SPA 使用 PKCE（见 12.3）。

**更新**请求体字段均可省略，语义同创建（`ttls` 传入的键覆盖对应值）。

---

## 11. 管理端：其他

### 11.1 系统配置（热更新，免重启）

```
GET /api/v1/admin/settings
→ 200 [ { "key": "security.password.min-length", "group": "安全", "type": "INT",
          "value": "8", "sensitive": false, "overridden": false,
          "allowedValues": [], "description": "密码最小长度", "updatedAt": null }, ... ]
```

- `sensitive: true` 的项（SMTP 密码、第三方登录 secret）value 恒为 `"******"`，PUT 时提交新值才生效
- `overridden: false` 表示当前显示的是默认值

```
PUT /api/v1/admin/settings/{key}
{ "value": "10" }          // 统一为字符串；BOOL 用 "true"/"false"，ENUM 用允许值
→ 200（返回更新后的 SettingView）
   404 配置项不存在 · 400 类型/取值不合法
```

**邮件连通性测试**：

```
POST /api/v1/admin/settings/mail/test   { "to": "me@example.com" }   → 202（异步发送）
   409 邮件功能未启用（先配置 mail.enabled 与 mail.host）
```

完整配置项清单见附录 13.3。

### 11.2 审计日志

```
GET /api/v1/admin/audit-logs?page=0&size=20&event=LOGIN_FAILURE&username=admin
→ 200 PageResponse
content 元素：
{ "id": 101, "userId": 1, "username": "admin", "event": "LOGIN_FAILURE",
  "detailJson": "{\"reason\":\"bad_credentials\"}",
  "clientIp": "1.2.3.4", "userAgent": "Mozilla/5.0 ...", "createdAt": "..." }
```

`event` 取值见附录 13.2；`detailJson` 为 JSON 字符串，前端可 `JSON.parse` 展示。

### 11.3 JWT 签名密钥

```
GET  /api/v1/admin/signing-keys
→ 200 [ { "kid": "...", "alg": "RS256", "active": true, "createdAt": "...", "rotatedAt": null } ]

POST /api/v1/admin/signing-keys/rotation
→ 201（新密钥立即用于签名；旧密钥保留在 JWKS 中验签，已签发 token 不失效）
```

---

## 12. OAuth/OIDC 流程（浏览器向）

本节面向"接入本用户中心登录"的第三方应用开发者；用户中心自身前端一般用不到。

### 12.1 发现文档

`GET /.well-known/openid-configuration` — 含 `authorization_endpoint`、`token_endpoint`、
`jwks_uri`、`userinfo_endpoint`、`end_session_endpoint`、`grant_types_supported` 等全部元数据。

### 12.2 授权码 + PKCE（机密客户端）

1. 跳转授权端点：
   `GET /oauth2/authorize?response_type=code&client_id=...&redirect_uri=...&scope=openid profile email&state=...&code_challenge=...&code_challenge_method=S256`
2. 未登录 → 跳转 `/login`（登录页）；需要同意 → 跳转 `/oauth2/consent`（用户确认）
3. 重定向回 `redirect_uri?code=...&state=...`（注意：同意轮次中的 `state` 为服务端生成，
   最终发码时恢复客户端原始 `state`）
4. 后端换取令牌：`POST /oauth2/token`（`grant_type=authorization_code&code=...&code_verifier=...&redirect_uri=...`，
   客户端认证 client_secret_basic/post）→ `access_token(JWT) + id_token + refresh_token`
5. 刷新：`grant_type=refresh_token`；撤销：`POST /oauth2/revoke`

### 12.3 公开客户端（SPA / 移动端）

创建应用时 `publicClient: true`（无 secret），必须使用 PKCE：
`code_verifier`（43–128 位随机串）→ `code_challenge = BASE64URL(SHA256(verifier))`，
token 请求带 `code_verifier`，客户端认证方式为 `none`。

### 12.4 设备授权流

```
POST /oauth2/device_authorization   （client_id + 客户端认证）
→ { "device_code": "...", "user_code": "XXXX-XXXX",
    "verification_uri": "http://.../oauth2/device_verification",
    "verification_uri_complete": "...", "expires_in": 600, "interval": 5 }
```

用户打开 `verification_uri` 输码/确认后，设备端按 `interval` 轮询 token 端点
（`grant_type=urn:ietf:params:oauth:grant-type:device_code`），
收到 `authorization_pending` 继续等待，`slow_down` 加长间隔。

### 12.5 登出（OIDC RP-Initiated Logout）

`GET /connect/logout?id_token_hint=...&post_logout_redirect_uri=...`
（`post_logout_redirect_uri` 须在应用配置中登记。）

### 12.6 令牌声明（JWT）

access_token / id_token 额外携带：`uid`（用户 ID 字符串）、`username`、`roles`（如 `["ROLE_USER"]`）；
scope 含 `profile` 时有 `name`，含 `email` 时有 `email_verified`。签名算法 RS256，公钥见 `jwks_uri`。

---

## 13. 附录

### 13.1 状态码速查

| 码 | 语义 | 典型场景 |
|---|---|---|
| 201 | 创建成功 | 注册、建用户/应用、TOTP 启用、重置密码、登录成功 |
| 202 | 已受理（异步/待验证） | 发验证码、TOTP_REQUIRED 登录、邮件测试 |
| 204 | 成功无内容 | 更新/删除/启停/登出 |
| 400 | 参数或业务校验失败 | 密码策略、验证码错误 |
| 401 | 未登录 | 会话过期 |
| 403 | 无权限 | 非 ADMIN、账号禁用、CSRF 失败 |
| 404 | 资源不存在 | 用户/应用/会话不存在 |
| 409 | 冲突 | 用户名/邮箱占用、应用停用、无挂起登录 |
| 423 | 被锁定 | 登录连续失败、TOTP 尝试过多 |
| 429 | 限流 | IP 失败过多、验证码发送过频 |

### 13.2 审计事件枚举

`LOGIN_SUCCESS` `LOGIN_FAILURE` `LOGOUT` `PASSWORD_CHANGED` `PASSWORD_RESET_REQUESTED`
`PASSWORD_RESET` `EMAIL_SET` `EMAIL_VERIFIED` `TOTP_SETUP` `TOTP_ENABLED` `TOTP_DISABLED`
`TOTP_RECOVERY_REGENERATED` `IDENTITY_BOUND` `IDENTITY_UNBOUND` `USER_CREATED` `USER_UPDATED`
`USER_STATUS_CHANGED` `USER_PASSWORD_RESET` `USER_DELETED` `CLIENT_CREATED` `CLIENT_UPDATED`
`CLIENT_STATUS_CHANGED` `CLIENT_SECRET_RESET` `CLIENT_DELETED` `SETTINGS_UPDATED`
`SIGNING_KEY_ROTATED` `MAIL_TESTED` `SESSION_REVOKED`

### 13.3 配置项全表（`PUT /api/v1/admin/settings/{key}`）

| key | 类型 | 默认 | 说明 |
|---|---|---|---|
| security.password.min-length | INT | 8 | 密码最小长度 |
| security.password.require-mixed-case | BOOL | true | 需大小写混合 |
| security.password.require-digit | BOOL | true | 需包含数字 |
| security.password.require-special | BOOL | false | 需包含特殊字符 |
| security.password.history-count | INT | 3 | 禁止与最近 N 个密码重复（0 关闭） |
| security.password.max-age-days | INT | 0 | 密码有效期天数（0 永不过期） |
| security.login.max-failures | INT | 5 | 账号锁定失败阈值 |
| security.login.lockout-minutes | INT | 15 | 锁定时长（分钟） |
| security.login.ip-max-failures | INT | 50 | IP 维度失败上限 |
| security.login.ip-window-minutes | INT | 60 | IP 统计窗口（分钟） |
| security.session.max-concurrent | INT | 5 | 单用户最大并发会话（超限踢最旧） |
| security.totp.required-for | ENUM | NONE | 强制两步验证：NONE / ADMIN / ALL |
| security.hsts.enabled | BOOL | false | HTTPS 下输出 HSTS 头 |
| security.notify.new-device | BOOL | true | 新设备登录邮件提醒 |
| security.captcha.provider | ENUM | NONE | 人机验证提供方：NONE / BUILTIN / TURNSTILE / RECAPTCHA |
| security.captcha.site-key | STRING | — | 前端 Site Key（Turnstile / reCAPTCHA） |
| security.captcha.secret | STRING(敏感) | — | 服务端密钥（加密存储） |
| security.captcha.actions | STRING | login-on-failure,register,password-reset,email-code | 需要验证的操作，逗号分隔 |
| security.captcha.ttl-minutes | INT | 5 | 内置验证码有效期（分钟） |
| security.audit.retention-days | INT | 365 | 审计日志保留天数 |
| email.code.ttl-minutes | INT | 10 | 邮箱验证码有效期 |
| email.code.send-interval-seconds | INT | 60 | 验证码发送最小间隔 |
| mail.enabled | BOOL | false | 启用邮件功能 |
| mail.host | STRING | — | SMTP 地址 |
| mail.port | INT | 587 | SMTP 端口 |
| mail.username | STRING | — | SMTP 账号 |
| mail.password | STRING(敏感) | — | SMTP 密码（加密存储，读取恒为 ******） |
| mail.from | STRING | — | 发件人 |
| mail.starttls | BOOL | true | STARTTLS |
| mail.ssl | BOOL | false | SSL 直连 |
| oauth2.github.enabled | BOOL | false | 启用 GitHub 登录 |
| oauth2.github.client-id | STRING | — | GitHub Client ID |
| oauth2.github.client-secret | STRING(敏感) | — | GitHub Client Secret |
| oauth2.google.enabled | BOOL | false | 启用 Google 登录 |
| oauth2.google.client-id | STRING | — | Google Client ID |
| oauth2.google.client-secret | STRING(敏感) | — | Google Client Secret |
| token.access-ttl-minutes | INT | 30 | 新建应用默认 access token TTL |
| token.refresh-ttl-days | INT | 14 | 新建应用默认 refresh token TTL |
| token.device-code-ttl-minutes | INT | 10 | 新建应用默认 device code TTL |
| general.site-name | STRING | 用户中心 | 站点名称（登录页/邮件标题） |
| general.cors-origins | STRING | — | 允许的跨域来源，逗号分隔 |
| general.registration.enabled | BOOL | true | 是否开放自助注册 |
