# UserSystem — 用户中心后端（OIDC 1.0 + OAuth 2.1）

基于 **Spring Boot 4.1.1 + Java 26 + Spring Authorization Server 7.1.1** 的用户中心。
支持 OIDC 1.0（含发现端点）与 OAuth 2.1 四种授权流，管理端为纯 REST API，
运行期配置存数据库（敏感项 AES-256-GCM 加密），写操作支持 `Idempotency-Key` 幂等。

**📖 前端接口文档：[docs/API.md](docs/API.md)**（通用约定、CSRF/幂等接入、全部接口的请求响应示例、配置项全表）

## 技术选型（能复用官方轮子的地方全部复用）

| 能力 | 实现 |
|---|---|
| OIDC/OAuth2 Provider | Spring Authorization Server（starter 由 Boot BOM 管版本） |
| 授权/令牌/同意记录存储 | SAS 官方 `JdbcOAuth2AuthorizationService` 等 JDBC 三件套（官方表结构） |
| 密码哈希 | Argon2id（spring-security-crypto，BC 兼容历史数据） |
| TOTP | googleauth + zxing 二维码 |
| 会话 | Spring Session Data Redis（indexed，支持多实例 SSO、会话列表/踢除） |
| 表结构 | Flyway（含 SAS 官方 schema 原文） |
| 第三方登录 | Spring Security oauth2-client + DB 版 `ClientRegistrationRepository` |

## 快速开始（本地）

1. 启动依赖（二选一）：
   - 便携环境：`F:\XCreate\.usersystem-env\start-env.cmd`（MySQL 8.4 + Redis 5，无需 Docker）
   - 自备：`docker compose up -d`（项目内 docker-compose.yml）
2. 生成主密钥：`python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())"`
3. 启动应用：
   ```bash
   export APP_MASTER_KEY=<上一步的密钥>
   export ADMIN_INITIAL_PASSWORD='Admin#2026'   # 可省略，省略则随机生成打印在日志
   ./gradlew bootRun
   ```
4. 冒烟验证（26 项，覆盖全部核心流程）：
   ```bash
   python scripts/smoke_test.py http://localhost:8080
   ```

### 引导配置（application.yaml，仅此四项无法入库）

| 配置 | 说明 |
|---|---|
| `spring.datasource.*` / `spring.data.redis.*` | DB/Redis 连接（先有库才能读配置） |
| `usersystem.issuer` | 发行者 URL，多实例/反代必填，留空按请求推导 |
| `usersystem.master-key` | 即 `APP_MASTER_KEY`，敏感配置加密密钥 |
| `usersystem.admin-initial-password` | 初始管理员密码 |

## 运行期配置（全部入库，管理后台热更新）

`GET /api/v1/admin/settings`（敏感值脱敏）｜`PUT /api/v1/admin/settings/{key}`｜`POST /api/v1/admin/settings/mail/test`

分组：**安全**（密码策略/密码历史/有效期、登录锁定阈值、并发会话上限、TOTP 强制策略、HSTS、审计保留天数、验证码 TTL/频控、新设备提醒）、**邮件**（SMTP，动态重建发送器）、**第三方登录**（GitHub/Google 凭据，加密存储，改后即生效）、**令牌**（新建应用默认 TTL）、**通用**（站点名、CORS、注册开关）。

## OIDC / OAuth 2.1 端点

`/.well-known/openid-configuration`（发现）｜`/oauth2/jwks`｜`/oauth2/authorize`｜`/oauth2/token`｜`/oauth2/revoke`｜`/oauth2/introspect`｜`/oauth2/device_authorization`｜`/oauth2/device_verification`｜`/userinfo`｜`/connect/logout`

授权流：**authorization_code + PKCE(S256)**、**refresh_token（轮换）**、**client_credentials**、**device_code**。
应用（client）类型：机密（secret_basic/post）与公开（PKCE，无 secret）。

## REST API（v1，ProblemDetail 错误语义，标准分页）

| 前缀 | 认证 | 资源 |
|---|---|---|
| `POST/GET/DELETE /api/v1/session`、`POST /api/v1/session/verification` | 公共/登录 | 会话（登录、当前用户、登出、TOTP 第二步） |
| `POST /api/v1/registrations` | 公共 | 自助注册（受 `general.registration.enabled` 控制） |
| `POST /api/v1/password-reset-requests` / `POST /api/v1/password-resets` | 公共 | 找回密码（响应恒定，防枚举） |
| `/api/v1/me`（GET/PUT）、`/api/v1/me/password`(PUT)、`/api/v1/me/email…`、`/api/v1/me/totp…`、`/api/v1/me/sessions…`、`/api/v1/me/identities…` | 登录 | 资料、改密、邮箱验证、TOTP+恢复码、会话管理、第三方绑定 |
| `/api/v1/admin/users…`、`/api/v1/admin/clients…`、`/api/v1/admin/roles`、`/api/v1/admin/settings…`、`/api/v1/admin/audit-logs`、`/api/v1/admin/signing-keys/rotation` | ADMIN | 用户、应用、角色、配置、审计、签名密钥 |

- 创建类 POST 支持 `Idempotency-Key` 头（Redis 快照 24h；同键异体 409；重放带 `X-Idempotent-Replayed: true`）
- 客户端 secret 仅创建/重置时明文返回一次（落库为哈希）
- **重置 secret 与删除操作不可恢复**，重复 DELETE 同一资源第二次为 404

## 安全特性

Argon2id 密码哈希与可配置密码策略（长度/复杂度/历史禁用/有效期）·
账号+IP 双维度防爆破（423/429）· 防账号枚举（注册/找回响应恒定）·
验证码与恢复码仅存哈希、单次有效 · TOTP 两步登录（可强制 ADMIN/ALL，新用户登录时引导绑定）·
并发会话上限与踢最旧 · 新设备登录邮件提醒 · 全量审计日志（IP/UA，保留期自动清理）·
人机验证（内置图形验证码 / Cloudflare Turnstile / Google reCAPTCHA，登录支持失败后自适应触发，范围可配）·
JWT 签名密钥轮换（旧密钥保留验签）· CSP/Referrer-Policy/X-Frame-Options/HSTS（可配）·
Cookie CSRF + Bearer 流程隔离 · 敏感配置 AES-256-GCM 落库。

## 项目结构

```
src/main/java/com/xcreate/usersystem/
├── api/          REST 控制器（自助 / 管理）
├── auth/         登录流程、TOTP、找回密码、邮箱验证、第三方登录
├── client/       OAuth 应用管理（SAS 之上的薄封装 + 启停元数据）
├── common/       审计、加密、幂等、限流、统一错误、分页
├── config/       安全链（4 条）、SAS Bean、引导初始化
├── keys/         JWT 签名密钥持久化与轮换
├── mail/         动态 SMTP + Thymeleaf 邮件模板
├── settings/     运行期配置（键定义 / 缓存 / 管理）
├── session/      会话吊销
├── user/         用户域（实体、策略、服务）
└── web/          浏览器页面（登录 / TOTP / 同意 / 设备验证）
src/main/resources/
├── db/migration/V1__init.sql     全部表结构（含 SAS 官方 schema）
└── templates/                    页面与邮件模板
```

## 测试

- 单元测试：`./gradlew test`（AES-GCM、密码策略、配置键、UserPrincipal 序列化 roundtrip）
- 端到端冒烟：`python scripts/smoke_test.py`（26 项，无第三方依赖）

## 已知边界

- 微信等国内平台登录不在本期（架构已留 Provider 扩展点，`DbClientRegistrationRepository` 加分支即可）
- 多实例部署时需固定 `usersystem.issuer` 并共享 MySQL/Redis
- WebAuthn/Passkey 为后续迭代方向
