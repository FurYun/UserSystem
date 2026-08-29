package com.xcreate.usersystem.auth.login;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.web.ClientInfo;
import com.xcreate.usersystem.mail.MailService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserRepository;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 登录完成后的统一处理：审计、最近登录信息、登录成功计数清零、并发会话上限（踢最旧）、新设备提醒。
 */
@Service
public class PostLoginProcessor {

	private final UserRepository userRepository;

	private final AuditService audit;

	private final SettingsService settings;

	private final LoginAttemptService loginAttemptService;

	private final StringRedisTemplate redis;

	private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;

	private final MailService mailService;

	public PostLoginProcessor(UserRepository userRepository, AuditService audit, SettingsService settings,
			LoginAttemptService loginAttemptService, StringRedisTemplate redis,
			FindByIndexNameSessionRepository<? extends Session> sessionRepository, MailService mailService) {
		this.userRepository = userRepository;
		this.audit = audit;
		this.settings = settings;
		this.loginAttemptService = loginAttemptService;
		this.redis = redis;
		this.sessionRepository = sessionRepository;
		this.mailService = mailService;
	}

	@Transactional
	public void process(User user, HttpServletRequest request) {
		String ip = ClientInfo.ip(request);
		loginAttemptService.recordSuccess(user.getUsername(), ip);

		user.setLastLoginAt(java.time.Instant.now());
		user.setLastLoginIp(ip);
		userRepository.save(user);

		audit.record(AuditEvent.LOGIN_SUCCESS, user, null, request);
		enforceSessionLimit(user, request);
		notifyNewDevice(user, request, ip);
	}

	private void enforceSessionLimit(User user, HttpServletRequest request) {
		int max = settings.getInt(SettingKey.SECURITY_SESSION_MAX_CONCURRENT);
		if (max <= 0) {
			return;
		}
		var sessions = sessionRepository
			.findByIndexNameAndIndexValue(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME,
					user.getUsername());
		if (sessions.size() < max) {
			return;
		}
		String currentSessionId = request.getSession(false) == null ? null : request.getSession().getId();
		List<? extends Session> ordered = sessions.values()
			.stream()
			.filter(s -> !s.getId().equals(currentSessionId) && !s.isExpired())
			.sorted(java.util.Comparator.comparing(Session::getLastAccessedTime))
			.toList();
		int toEvict = sessions.size() - max + 1;
		for (int i = 0; i < toEvict && i < ordered.size(); i++) {
			sessionRepository.deleteById(ordered.get(i).getId());
		}
	}

	private void notifyNewDevice(User user, HttpServletRequest request, String ip) {
		if (!settings.getBool(SettingKey.SECURITY_NOTIFY_NEW_DEVICE) || !user.isEmailVerified()) {
			return;
		}
		String fingerprint = sha256(ip + "|" + ClientInfo.userAgent(request));
		String key = "user:devices:" + user.getId();
		Long added = redis.opsForSet().add(key, fingerprint);
		if (added == null || added == 0L) {
			return;
		}
		redis.expire(key, Duration.ofDays(365));
		mailService.sendNewDeviceLogin(user, ip, ClientInfo.userAgent(request));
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
