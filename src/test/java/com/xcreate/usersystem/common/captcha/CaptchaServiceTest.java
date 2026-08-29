package com.xcreate.usersystem.common.captcha;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;

import com.xcreate.usersystem.auth.login.LoginAttemptService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.mockito.Mockito;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CaptchaServiceTest {

	private SettingsService settings;

	private StringRedisTemplate redis;

	private ValueOperations<String, String> valueOps;

	private LoginAttemptService loginAttemptService;

	private CaptchaChallengeRenderer renderer;

	private CaptchaService captchaService;

	@BeforeEach
	@SuppressWarnings("unchecked")
	void setUp() {
		settings = mock(SettingsService.class);
		redis = mock(StringRedisTemplate.class);
		valueOps = mock(ValueOperations.class);
		rateLimit(mock(RateLimitService.class));
		loginAttemptService = mock(LoginAttemptService.class);
		renderer = mock(CaptchaChallengeRenderer.class);
		captchaService = new CaptchaService(settings, redis, rateLimit, loginAttemptService, renderer);
		lenient().when(redis.opsForValue()).thenReturn(valueOps);
		lenient().when(settings.getString(SettingKey.SECURITY_CAPTCHA_PROVIDER)).thenReturn("NONE");
		lenient().when(settings.getString(SettingKey.SECURITY_CAPTCHA_ACTIONS)).thenReturn("");
	}

	private RateLimitService rateLimit;

	private void rateLimit(RateLimitService mock) {
		this.rateLimit = mock;
		lenient().when(mock.increment(anyString(), any(Duration.class))).thenReturn(1L);
	}

	private void provider(String value) {
		lenient().when(settings.getString(SettingKey.SECURITY_CAPTCHA_PROVIDER)).thenReturn(value);
	}

	private void actions(String value) {
		lenient().when(settings.getString(SettingKey.SECURITY_CAPTCHA_ACTIONS)).thenReturn(value);
	}

	private static String sha256Hex(String value) {
		try {
			return HexFormat.of()
				.formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

	// ---------- 配置探测 ----------

	@Test
	void configReportsNoneWhenDisabled() {
		provider("NONE");
		actions("register");
		var config = captchaService.config();
		assertThat(config.provider()).isEqualTo("NONE");
		assertThat(config.loginMode()).isEqualTo("never");
		assertThat(config.actions()).containsExactly("register");
	}

	@Test
	void configExposesSiteKeyOnlyForCloudProviders() {
		provider("TURNSTILE");
		lenient().when(settings.getString(SettingKey.SECURITY_CAPTCHA_SITE_KEY)).thenReturn("site-key");
		assertThat(captchaService.config().siteKey()).isEqualTo("site-key");
		provider("BUILTIN");
		assertThat(captchaService.config().siteKey()).isNull();
	}

	// ---------- 内置验证码 ----------

	@Test
	void builtinChallengeStoresHashedAnswerAndReturnsImage() {
		provider("BUILTIN");
		lenient().when(settings.getInt(SettingKey.SECURITY_CAPTCHA_TTL_MINUTES)).thenReturn(5);
		lenient().when(renderer.render()).thenReturn(new CaptchaChallengeRenderer.RenderedChallenge("AB12", "data:"));

		var challenge = captchaService.challenge("1.2.3.4");

		assertThat(challenge.provider()).isEqualTo("BUILTIN");
		assertThat(challenge.captchaId()).isNotBlank();
		assertThat(challenge.image()).isEqualTo("data:");
		verify(valueOps).set(eq("captcha:" + challenge.captchaId()), eq(sha256Hex("ab12")), any(Duration.class));
	}

	@Test
	void builtinVerifyAcceptsCaseInsensitiveAnswerAndConsumesIt() {
		provider("BUILTIN");
		when(valueOps.get("captcha:id-1")).thenReturn(sha256Hex("ab12"));
		when(redis.delete("captcha:id-1")).thenReturn(true);

		assertThatCode(() -> captchaService.verify("register", "id-1", " aB12 ", null, null))
			.doesNotThrowAnyException();
	}

	@Test
	void builtinVerifyRejectsWrongOrExpiredAnswer() {
		provider("BUILTIN");
		actions("register");
		when(valueOps.get("captcha:id-1")).thenReturn(sha256Hex("ab12"));
		when(redis.delete("captcha:id-1")).thenReturn(true);

		ApiException wrong = verifyFailure(() -> captchaService.verify("register", "id-1", "zz99", null, null));
		assertThat(wrong.getBody().getProperties()).containsEntry("captchaRequired", true);

		when(valueOps.get("captcha:id-2")).thenReturn(null);
		assertThatThrownBy(() -> captchaService.verify("register", "id-2", "ab12", null, null))
			.isInstanceOf(ApiException.class);
	}

	private ApiException verifyFailure(Runnable action) {
		try {
			action.run();
		}
		catch (ApiException ex) {
			return ex;
		}
		throw new AssertionError("expected ApiException");
	}

	@Test
	void verifyIsNoOpWhenProviderNone() {
		provider("NONE");
		actions("register");
		assertThatCode(() -> captchaService.verify("register", null, null, null, null))
			.doesNotThrowAnyException();
	}

	// ---------- 自适应登录 ----------

	@Test
	void loginRequiredFollowsAdaptiveMode() {
		provider("BUILTIN");
		actions("login-on-failure,register");

		when(loginAttemptService.hasRecentFailures("alice", "1.2.3.4")).thenReturn(true);
		assertThat(captchaService.loginRequired("alice", "1.2.3.4")).isTrue();

		when(loginAttemptService.hasRecentFailures("alice", "1.2.3.4")).thenReturn(false);
		assertThat(captchaService.loginRequired("alice", "1.2.3.4")).isFalse();
	}

	@Test
	void loginRequiredAlwaysMode() {
		provider("BUILTIN");
		actions("login");
		assertThat(captchaService.loginRequired("alice", null)).isTrue();
	}

	// ---------- 云端提供方 ----------

	@Test
	void cloudVerifyRequiresToken() {
		provider("TURNSTILE");
		actions("register");
		assertThatThrownBy(() -> captchaService.verify("register", null, null, null, null))
			.isInstanceOf(ApiException.class);
	}

	@Test
	void challengeForNoneProviderNeedsNoSetup() {
		provider("NONE");
		var challenge = captchaService.challenge("1.2.3.4");
		assertThat(challenge.provider()).isEqualTo("NONE");
		assertThat(challenge.captchaId()).isNull();
	}

}
