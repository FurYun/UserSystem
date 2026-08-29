package com.xcreate.usersystem.auth.email;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HexFormat;

import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.mail.MailService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.User;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

/**
 * 邮箱验证码：Redis 存 SHA-256 哈希（不存明文）、单次有效、TTL 与发送频控可配置。
 */
@Service
public class EmailVerificationService {

	private static final SecureRandom RANDOM = new SecureRandom();

	private final StringRedisTemplate redis;

	private final MailService mailService;

	private final SettingsService settings;

	private final RateLimitService rateLimit;

	public EmailVerificationService(StringRedisTemplate redis, MailService mailService, SettingsService settings,
			RateLimitService rateLimit) {
		this.redis = redis;
		this.mailService = mailService;
		this.settings = settings;
		this.rateLimit = rateLimit;
	}

	/** 发送验证码（对新邮箱或待验证邮箱）。 */
	public void send(User user, String targetEmail) {
		Long remaining = redis.getExpire(cooldownKey(user.getId()));
		if (remaining != null && remaining > 0) {
			throw ApiException.tooManyRequests("发送过于频繁，请 " + remaining + " 秒后再试");
		}
		String code = generateCode();
		int ttl = Math.max(1, settings.getInt(SettingKey.EMAIL_CODE_TTL_MINUTES));
		redis.opsForValue().set(codeKey(user.getId()), sha256(code), Duration.ofMinutes(ttl));
		redis.opsForValue().set(cooldownKey(user.getId()), "1",
				Duration.ofSeconds(Math.max(5, settings.getInt(SettingKey.EMAIL_CODE_SEND_INTERVAL_SECONDS))));
		mailService.sendVerificationCode(targetEmail, code, ttl);
	}

	/** 校验并消费验证码。 */
	public void verify(User user, String code) {
		String key = codeKey(user.getId());
		String storedHash = redis.opsForValue().get(key);
		if (storedHash == null || code == null || code.isBlank()) {
			throw ApiException.badRequest("验证码已过期或不正确");
		}
		if (!MessageDigest.isEqual(storedHash.getBytes(), sha256(code.trim()).getBytes())) {
			throw ApiException.badRequest("验证码不正确");
		}
		redis.delete(key);
		redis.delete(cooldownKey(user.getId()));
	}

	/** 邮件是否可用（未启用时引导管理员先配置 SMTP）。 */
	public void requireMailEnabled() {
		if (!settings.getBool(SettingKey.MAIL_ENABLED)) {
			throw ApiException.conflict("邮件功能未启用，请联系管理员在系统设置中配置 SMTP");
		}
	}

	public void requireEmail(String email) {
		if (!StringUtils.hasText(email)) {
			throw ApiException.badRequest("账号未设置邮箱");
		}
	}

	private String generateCode() {
		int length = 6;
		StringBuilder sb = new StringBuilder(length);
		for (int i = 0; i < length; i++) {
			sb.append(RANDOM.nextInt(10));
		}
		return sb.toString();
	}

	private String codeKey(Long userId) {
		return "email:verify:" + userId;
	}

	private String cooldownKey(Long userId) {
		return "email:cooldown:" + userId;
	}

	private String sha256(String value) {
		try {
			return HexFormat.of()
				.formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

}
