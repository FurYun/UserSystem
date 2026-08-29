package com.xcreate.usersystem.common.captcha;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import com.xcreate.usersystem.auth.login.LoginAttemptService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

/**
 * 人机验证：NONE / 内置图形验证码 / Cloudflare Turnstile / Google reCAPTCHA。
 * 保护范围由 security.captcha.actions 配置（login-on-failure 为登录失败后自适应），
 * 验证码答案仅存 SHA-256 哈希且单次有效。
 */
@Service
public class CaptchaService {

	private static final String CHALLENGE_PREFIX = "captcha:";

	private static final int CHALLENGE_IP_LIMIT = 30;

	private static final HttpClient HTTP = HttpClient.newBuilder()
		.connectTimeout(Duration.ofSeconds(5))
		.build();

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private final SettingsService settings;

	private final StringRedisTemplate redis;

	private final RateLimitService rateLimit;

	private final LoginAttemptService loginAttemptService;

	private final CaptchaChallengeRenderer renderer;

	public CaptchaService(SettingsService settings, StringRedisTemplate redis, RateLimitService rateLimit,
			LoginAttemptService loginAttemptService, CaptchaChallengeRenderer renderer) {
		this.settings = settings;
		this.redis = redis;
		this.rateLimit = rateLimit;
		this.loginAttemptService = loginAttemptService;
		this.renderer = renderer;
	}

	public record CaptchaConfig(String provider, String siteKey, List<String> actions, String loginMode) {

	}

	public record CaptchaChallenge(String provider, String captchaId, String image, String siteKey) {

	}

	/** 前端探测：当前提供方、需要验证的操作列表与登录模式（never/on-failure/always）。 */
	public CaptchaConfig config() {
		String provider = provider();
		Set<String> actions = actions();
		String loginMode = actions.contains("login") ? "always"
				: actions.contains("login-on-failure") ? "on-failure" : "never";
		List<String> visible = actions.stream().filter(a -> !"login-on-failure".equals(a)).sorted().toList();
		String siteKey = provider.equals("TURNSTILE") || provider.equals("RECAPTCHA")
				? settings.getString(SettingKey.SECURITY_CAPTCHA_SITE_KEY).trim() : null;
		return new CaptchaConfig(provider, siteKey, visible, loginMode);
	}

	/** 发放验证挑战：内置返回图片，云端返回 siteKey，NONE 直接返回提供方。 */
	public CaptchaChallenge challenge(String ip) {
		String provider = provider();
		return switch (provider) {
			case "BUILTIN" -> builtinChallenge(ip);
			case "TURNSTILE", "RECAPTCHA" -> new CaptchaChallenge(provider, null, null,
					settings.getString(SettingKey.SECURITY_CAPTCHA_SITE_KEY).trim());
			default -> new CaptchaChallenge("NONE", null, null, null);
		};
	}

	/** 登录是否需要验证：actions 含 login 恒定要求；含 login-on-failure 时按最近失败记录自适应。 */
	public boolean loginRequired(String username, String ip) {
		Set<String> actions = actions();
		if (actions.contains("login")) {
			return true;
		}
		return actions.contains("login-on-failure") && loginAttemptService.hasRecentFailures(username, ip);
	}

	/** 普通操作是否需要验证。 */
	public boolean isRequired(String action) {
		return actions().contains(action);
	}

	/** 校验登录请求（仅当需要时真正校验）。 */
	public void verifyForLogin(String username, String ip, String captchaId, String captchaAnswer,
			String captchaToken) {
		if (!loginRequired(username, ip)) {
			return;
		}
		doVerify(captchaId, captchaAnswer, captchaToken, ip);
	}

	/** 校验普通操作（仅当需要时真正校验）。 */
	public void verify(String action, String captchaId, String captchaAnswer, String captchaToken, String ip) {
		if (!isRequired(action)) {
			return;
		}
		doVerify(captchaId, captchaAnswer, captchaToken, ip);
	}

	private void doVerify(String captchaId, String captchaAnswer, String captchaToken, String ip) {
		switch (provider()) {
			case "BUILTIN" -> verifyBuiltin(captchaId, captchaAnswer);
			case "TURNSTILE", "RECAPTCHA" -> verifyCloud(captchaToken, ip);
			default -> {
			}
		}
	}

	private void verifyBuiltin(String captchaId, String answer) {
		if (captchaId == null || captchaId.isBlank() || answer == null || answer.isBlank()) {
			throw captchaFailed("请输入图形验证码");
		}
		String key = CHALLENGE_PREFIX + captchaId.trim();
		String stored = redis.opsForValue().get(key);
		redis.delete(key);
		if (stored == null) {
			throw captchaFailed("验证码已过期，请刷新后重试");
		}
		String normalized = answer.trim().toLowerCase(Locale.ROOT);
		if (!MessageDigest.isEqual(stored.getBytes(StandardCharsets.UTF_8), sha256Hex(normalized).getBytes(StandardCharsets.UTF_8))) {
			throw captchaFailed("验证码不正确");
		}
	}

	private void verifyCloud(String token, String ip) {
		if (token == null || token.isBlank()) {
			throw captchaFailed("请完成人机验证");
		}
		String endpoint = switch (provider()) {
			case "TURNSTILE" -> "https://challenges.cloudflare.com/turnstile/v0/siteverify";
			default -> "https://www.google.com/recaptcha/api/siteverify";
		};
		String form = "secret=" + urlEncode(settings.getString(SettingKey.SECURITY_CAPTCHA_SECRET))
				+ "&response=" + urlEncode(token.trim())
				+ (ip == null ? "" : "&remoteip=" + urlEncode(ip));
		try {
			HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint))
				.header("Content-Type", "application/x-www-form-urlencoded")
				.timeout(Duration.ofSeconds(5))
				.POST(HttpRequest.BodyPublishers.ofString(form, StandardCharsets.UTF_8))
				.build();
			HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
			JsonNode node = JSON.readTree(response.body());
			if (!node.path("success").asBoolean(false)) {
				throw captchaFailed("人机验证未通过，请重试");
			}
		}
		catch (java.io.IOException ex) {
			// 云端验证失败必须放行还是拒绝？安全优先：拒绝
			throw captchaFailed("验证服务暂时不可用，请稍后重试");
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw captchaFailed("验证服务暂时不可用，请稍后重试");
		}
	}

	private CaptchaChallenge builtinChallenge(String ip) {
		long count = rateLimit.increment("captcha:ip:" + ip, Duration.ofSeconds(60));
		if (count > CHALLENGE_IP_LIMIT) {
			throw ApiException.tooManyRequests("获取验证码过于频繁，请稍后再试");
		}
		CaptchaChallengeRenderer.RenderedChallenge rendered = renderer.render();
		String id = java.util.UUID.randomUUID().toString();
		redis.opsForValue().set(CHALLENGE_PREFIX + id, sha256Hex(rendered.code().toLowerCase(Locale.ROOT)),
				Duration.ofMinutes(Math.max(1, settings.getInt(SettingKey.SECURITY_CAPTCHA_TTL_MINUTES))));
		return new CaptchaChallenge("BUILTIN", id, rendered.image(), null);
	}

	private String provider() {
		return settings.getString(SettingKey.SECURITY_CAPTCHA_PROVIDER).trim().toUpperCase(Locale.ROOT);
	}

	private Set<String> actions() {
		return Arrays.stream(settings.getString(SettingKey.SECURITY_CAPTCHA_ACTIONS).split(","))
			.map(String::trim)
			.filter(s -> !s.isEmpty())
			.map(s -> s.toLowerCase(Locale.ROOT))
			.collect(Collectors.toUnmodifiableSet());
	}

	private ApiException captchaFailed(String detail) {
		ApiException ex = ApiException.badRequest(detail);
		ex.getBody().setProperty("captchaRequired", true);
		return ex;
	}

	private String sha256Hex(String value) {
		try {
			return HexFormat.of().formatHex(
					MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

	private String urlEncode(String value) {
		return java.net.URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

}
