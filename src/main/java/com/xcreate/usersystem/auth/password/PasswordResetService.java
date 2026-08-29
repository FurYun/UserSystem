package com.xcreate.usersystem.auth.password;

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
import com.xcreate.usersystem.user.UserRepository;
import com.xcreate.usersystem.user.UserService;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/**
 * 找回密码：验证码哈希存储、单次有效、防账号枚举（请求响应恒定）、成功后吊销全部会话。
 */
@Service
public class PasswordResetService {

	private static final SecureRandom RANDOM = new SecureRandom();

	private final UserRepository userRepository;

	private final UserService userService;

	private final StringRedisTemplate redis;

	private final MailService mailService;

	private final SettingsService settings;

	private final RateLimitService rateLimit;

	private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;

	public PasswordResetService(UserRepository userRepository, UserService userService, StringRedisTemplate redis,
			MailService mailService, SettingsService settings, RateLimitService rateLimit,
			FindByIndexNameSessionRepository<? extends Session> sessionRepository) {
		this.userRepository = userRepository;
		this.userService = userService;
		this.redis = redis;
		this.mailService = mailService;
		this.settings = settings;
		this.rateLimit = rateLimit;
		this.sessionRepository = sessionRepository;
	}

	/** 请求重置验证码。响应内容恒定，不暴露账号是否存在。 */
	public void request(String email, String ip) {
		int windowMinutes = Math.max(1, settings.getInt(SettingKey.SECURITY_LOGIN_IP_WINDOW_MINUTES));
		long count = rateLimit.increment("pwdreset:ip:" + ip, Duration.ofMinutes(windowMinutes));
		if (count > 20) {
			throw ApiException.tooManyRequests("请求过于频繁，请稍后再试");
		}
		if (!StringUtils.hasText(email) || !settings.getBool(SettingKey.MAIL_ENABLED)) {
			return;
		}
		User user = userRepository.findByEmailIgnoreCase(email.trim()).orElse(null);
		if (user == null || !user.isEmailVerified() || user.getStatus() != com.xcreate.usersystem.user.UserStatus.ACTIVE) {
			return;
		}
		Long cooldown = redis.getExpire(cooldownKey(user.getId()));
		if (cooldown != null && cooldown > 0) {
			return;
		}
		String code = generateCode();
		int ttl = Math.max(1, settings.getInt(SettingKey.EMAIL_CODE_TTL_MINUTES));
		redis.opsForValue().set(codeKey(user.getId()), sha256(code), Duration.ofMinutes(ttl));
		redis.opsForValue().set(cooldownKey(user.getId()), "1",
				Duration.ofSeconds(Math.max(60, settings.getInt(SettingKey.EMAIL_CODE_SEND_INTERVAL_SECONDS))));
		mailService.sendPasswordResetCode(user.getEmail(), code, ttl);
	}

	/** 使用验证码完成重置：校验策略与历史，重置后吊销所有会话。 */
	@Transactional
	public void reset(String email, String code, String newPassword) {
		if (!StringUtils.hasText(email) || !StringUtils.hasText(code)) {
			throw ApiException.badRequest("参数不完整");
		}
		User user = userRepository.findByEmailIgnoreCase(email.trim())
			.orElseThrow(() -> ApiException.badRequest("验证码不正确或已过期"));
		String storedHash = redis.opsForValue().get(codeKey(user.getId()));
		if (storedHash == null || !MessageDigest.isEqual(storedHash.getBytes(),
				sha256(code.trim()).getBytes(StandardCharsets.UTF_8))) {
			throw ApiException.badRequest("验证码不正确或已过期");
		}
		userService.applyNewPassword(user, newPassword);
		redis.delete(codeKey(user.getId()));
		redis.delete(cooldownKey(user.getId()));
		revokeAllSessions(user);
	}

	private void revokeAllSessions(User user) {
		var sessions = sessionRepository
			.findByIndexNameAndIndexValue(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME,
					user.getUsername());
		sessions.keySet().forEach(sessionRepository::deleteById);
	}

	private String generateCode() {
		StringBuilder sb = new StringBuilder(6);
		for (int i = 0; i < 6; i++) {
			sb.append(RANDOM.nextInt(10));
		}
		return sb.toString();
	}

	private String codeKey(Long userId) {
		return "pwdreset:" + userId;
	}

	private String cooldownKey(Long userId) {
		return "pwdreset:cooldown:" + userId;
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
