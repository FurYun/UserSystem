package com.xcreate.usersystem.settings;

/**
 * 全部运行期可变配置项的声明（键、类型、默认值、分组、是否敏感）。
 * 数据库 system_settings 仅存显式覆盖值，未配置时回退到这里的默认值。
 */
public enum SettingKey {

	// ---------- 安全 ----------
	SECURITY_PASSWORD_MIN_LENGTH("security.password.min-length", SettingGroup.SECURITY, SettingType.INT, "8",
			false, "密码最小长度"),
	SECURITY_PASSWORD_REQUIRE_MIXED_CASE("security.password.require-mixed-case", SettingGroup.SECURITY,
			SettingType.BOOL, "true", false, "密码需同时包含大小写字母"),
	SECURITY_PASSWORD_REQUIRE_DIGIT("security.password.require-digit", SettingGroup.SECURITY, SettingType.BOOL,
			"true", false, "密码需包含数字"),
	SECURITY_PASSWORD_REQUIRE_SPECIAL("security.password.require-special", SettingGroup.SECURITY, SettingType.BOOL,
			"false", false, "密码需包含特殊字符"),
	SECURITY_PASSWORD_HISTORY_COUNT("security.password.history-count", SettingGroup.SECURITY, SettingType.INT, "3",
			false, "禁止与最近 N 个历史密码重复，0 表示不检查"),
	SECURITY_PASSWORD_MAX_AGE_DAYS("security.password.max-age-days", SettingGroup.SECURITY, SettingType.INT, "0",
			false, "密码有效期（天），0 表示永不过期"),
	SECURITY_LOGIN_MAX_FAILURES("security.login.max-failures", SettingGroup.SECURITY, SettingType.INT, "5", false,
			"同一账号连续登录失败锁定阈值"),
	SECURITY_LOGIN_LOCKOUT_MINUTES("security.login.lockout-minutes", SettingGroup.SECURITY, SettingType.INT, "15",
			false, "账号锁定时长（分钟）"),
	SECURITY_LOGIN_IP_MAX_FAILURES("security.login.ip-max-failures", SettingGroup.SECURITY, SettingType.INT, "50",
			false, "同一 IP 窗口内登录失败上限"),
	SECURITY_LOGIN_IP_WINDOW_MINUTES("security.login.ip-window-minutes", SettingGroup.SECURITY, SettingType.INT,
			"60", false, "IP 维度限流统计窗口（分钟）"),
	SECURITY_SESSION_MAX_CONCURRENT("security.session.max-concurrent", SettingGroup.SECURITY, SettingType.INT, "5",
			false, "单用户最大并发会话数，超限踢除最早的会话"),
	SECURITY_TOTP_REQUIRED_FOR("security.totp.required-for", SettingGroup.SECURITY, SettingType.ENUM, "NONE",
			false, "强制两步验证范围", "NONE,ADMIN,ALL"),
	SECURITY_NOTIFY_NEW_DEVICE("security.notify.new-device", SettingGroup.SECURITY, SettingType.BOOL, "true",
			false, "新设备登录发送邮件提醒"),
	SECURITY_HSTS_ENABLED("security.hsts.enabled", SettingGroup.SECURITY, SettingType.BOOL, "false", false,
			"对 HTTPS 请求启用 HSTS（Strict-Transport-Security）响应头"),
	SECURITY_CAPTCHA_PROVIDER("security.captcha.provider", SettingGroup.SECURITY, SettingType.ENUM, "NONE",
			false, "人机验证提供方", "NONE,BUILTIN,TURNSTILE,RECAPTCHA"),
	SECURITY_CAPTCHA_SITE_KEY("security.captcha.site-key", SettingGroup.SECURITY, SettingType.STRING, "",
			false, "人机验证前端 Site Key（Turnstile / reCAPTCHA）"),
	SECURITY_CAPTCHA_SECRET("security.captcha.secret", SettingGroup.SECURITY, SettingType.STRING, "", true,
			"人机验证服务端密钥（加密存储）"),
	SECURITY_CAPTCHA_ACTIONS("security.captcha.actions", SettingGroup.SECURITY, SettingType.STRING,
			"login-on-failure,register,password-reset,email-code", false,
			"需要人机验证的操作：login,login-on-failure,register,password-reset,email-code"),
	SECURITY_CAPTCHA_TTL_MINUTES("security.captcha.ttl-minutes", SettingGroup.SECURITY, SettingType.INT, "5",
			false, "内置验证码有效期（分钟）"),
	SECURITY_AUDIT_RETENTION_DAYS("security.audit.retention-days", SettingGroup.SECURITY, SettingType.INT, "365",
			false, "审计日志保留天数"),

	// ---------- 邮箱验证 ----------
	EMAIL_CODE_TTL_MINUTES("email.code.ttl-minutes", SettingGroup.SECURITY, SettingType.INT, "10", false,
			"邮箱验证码有效期（分钟）"),
	EMAIL_CODE_SEND_INTERVAL_SECONDS("email.code.send-interval-seconds", SettingGroup.SECURITY, SettingType.INT,
			"60", false, "两次发送验证码的最小间隔（秒）"),

	// ---------- 邮件（SMTP） ----------
	MAIL_ENABLED("mail.enabled", SettingGroup.MAIL, SettingType.BOOL, "false", false, "是否启用邮件发送"),
	MAIL_HOST("mail.host", SettingGroup.MAIL, SettingType.STRING, "", false, "SMTP 服务器地址"),
	MAIL_PORT("mail.port", SettingGroup.MAIL, SettingType.INT, "587", false, "SMTP 端口"),
	MAIL_USERNAME("mail.username", SettingGroup.MAIL, SettingType.STRING, "", false, "SMTP 账号"),
	MAIL_PASSWORD("mail.password", SettingGroup.MAIL, SettingType.STRING, "", true, "SMTP 密码（加密存储）"),
	MAIL_FROM("mail.from", SettingGroup.MAIL, SettingType.STRING, "", false, "发件人地址"),
	MAIL_STARTTLS("mail.starttls", SettingGroup.MAIL, SettingType.BOOL, "true", false, "启用 STARTTLS"),
	MAIL_SSL("mail.ssl", SettingGroup.MAIL, SettingType.BOOL, "false", false, "启用 SSL 直连"),

	// ---------- 第三方登录 ----------
	OAUTH2_GITHUB_ENABLED("oauth2.github.enabled", SettingGroup.EXTERNAL_LOGIN, SettingType.BOOL, "false", false,
			"启用 GitHub 登录"),
	OAUTH2_GITHUB_CLIENT_ID("oauth2.github.client-id", SettingGroup.EXTERNAL_LOGIN, SettingType.STRING, "", false,
			"GitHub OAuth App Client ID"),
	OAUTH2_GITHUB_CLIENT_SECRET("oauth2.github.client-secret", SettingGroup.EXTERNAL_LOGIN, SettingType.STRING, "",
			true, "GitHub OAuth App Client Secret（加密存储）"),
	OAUTH2_GOOGLE_ENABLED("oauth2.google.enabled", SettingGroup.EXTERNAL_LOGIN, SettingType.BOOL, "false", false,
			"启用 Google 登录"),
	OAUTH2_GOOGLE_CLIENT_ID("oauth2.google.client-id", SettingGroup.EXTERNAL_LOGIN, SettingType.STRING, "", false,
			"Google OAuth Client ID"),
	OAUTH2_GOOGLE_CLIENT_SECRET("oauth2.google.client-secret", SettingGroup.EXTERNAL_LOGIN, SettingType.STRING, "",
			true, "Google OAuth Client Secret（加密存储）"),

	// ---------- 令牌默认值（新建应用时应用） ----------
	TOKEN_ACCESS_TTL_MINUTES("token.access-ttl-minutes", SettingGroup.TOKEN, SettingType.INT, "30", false,
			"新建应用默认 access token 有效期（分钟）"),
	TOKEN_REFRESH_TTL_DAYS("token.refresh-ttl-days", SettingGroup.TOKEN, SettingType.INT, "14", false,
			"新建应用默认 refresh token 有效期（天）"),
	TOKEN_DEVICE_CODE_TTL_MINUTES("token.device-code-ttl-minutes", SettingGroup.TOKEN, SettingType.INT, "10", false,
			"新建应用默认 device code 有效期（分钟）"),

	// ---------- 通用 ----------
	GENERAL_SITE_NAME("general.site-name", SettingGroup.GENERAL, SettingType.STRING, "用户中心", false,
			"站点名称（登录页等展示）"),
	GENERAL_CORS_ORIGINS("general.cors-origins", SettingGroup.GENERAL, SettingType.STRING, "", false,
			"API 允许的跨域来源，逗号分隔"),
	GENERAL_REGISTRATION_ENABLED("general.registration.enabled", SettingGroup.GENERAL, SettingType.BOOL, "true",
			false, "是否开放自助注册");

	private final String key;

	private final String group;

	private final SettingType type;

	private final String defaultValue;

	private final boolean sensitive;

	private final String description;

	private final String[] allowedValues;

	SettingKey(String key, String group, SettingType type, String defaultValue, boolean sensitive,
			String description) {
		this(key, group, type, defaultValue, sensitive, description, null);
	}

	SettingKey(String key, String group, SettingType type, String defaultValue, boolean sensitive,
			String description, String allowedValues) {
		this.key = key;
		this.group = group;
		this.type = type;
		this.defaultValue = defaultValue;
		this.sensitive = sensitive;
		this.description = description;
		this.allowedValues = allowedValues == null ? new String[0] : allowedValues.split(",");
	}

	public String key() {
		return key;
	}

	public String group() {
		return group;
	}

	public SettingType type() {
		return type;
	}

	public String defaultValue() {
		return defaultValue;
	}

	public boolean sensitive() {
		return sensitive;
	}

	public String description() {
		return description;
	}

	public String[] allowedValues() {
		return allowedValues;
	}

	/** 按完整键名查找配置项。 */
	public static SettingKey valueOfKey(String key) {
		for (SettingKey k : values()) {
			if (k.key.equals(key)) {
				return k;
			}
		}
		return null;
	}

	/** 配置分组展示名。 */
	public static final class SettingGroup {

		public static final String SECURITY = "安全";

		public static final String MAIL = "邮件";

		public static final String EXTERNAL_LOGIN = "第三方登录";

		public static final String TOKEN = "令牌";

		public static final String GENERAL = "通用";

		private SettingGroup() {
		}

	}

	public enum SettingType {

		STRING, INT, BOOL, ENUM

	}

}
