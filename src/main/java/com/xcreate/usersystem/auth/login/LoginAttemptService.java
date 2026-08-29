package com.xcreate.usersystem.auth.login;

import java.time.Duration;
import java.util.Locale;

import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.stereotype.Service;

/**
 * 登录防爆破：账号 + IP 双维度 Redis 计数。
 * 账号维度超限 → 423（锁定）；IP 维度超限 → 429（限流）。
 */
@Service
public class LoginAttemptService {

	private final RateLimitService rateLimit;

	private final SettingsService settings;

	public LoginAttemptService(RateLimitService rateLimit, SettingsService settings) {
		this.rateLimit = rateLimit;
		this.settings = settings;
	}

	public void assertAllowed(String username, String ip) {
		int maxFailures = settings.getInt(SettingKey.SECURITY_LOGIN_MAX_FAILURES);
		int lockoutMinutes = settings.getInt(SettingKey.SECURITY_LOGIN_LOCKOUT_MINUTES);
		if (maxFailures > 0 && username != null) {
			long failures = rateLimit.current(userKey(username));
			if (failures >= maxFailures) {
				throw new AccountLockedException("账号已临时锁定，请约 " + lockoutMinutes + " 分钟后再试");
			}
		}
		int ipMax = settings.getInt(SettingKey.SECURITY_LOGIN_IP_MAX_FAILURES);
		if (ipMax > 0 && ip != null) {
			long ipFailures = rateLimit.current(ipKey(ip));
			if (ipFailures >= ipMax) {
				throw ApiException.tooManyRequests("该来源登录尝试过于频繁，请稍后再试");
			}
		}
	}

	public void recordFailure(String username, String ip) {
		int lockoutMinutes = settings.getInt(SettingKey.SECURITY_LOGIN_LOCKOUT_MINUTES);
		Duration window = Duration.ofMinutes(Math.max(1, lockoutMinutes));
		if (username != null) {
			rateLimit.increment(userKey(username), window);
		}
		int ipWindow = Math.max(1, settings.getInt(SettingKey.SECURITY_LOGIN_IP_WINDOW_MINUTES));
		if (ip != null) {
			rateLimit.increment(ipKey(ip), Duration.ofMinutes(ipWindow));
		}
	}

	public void recordSuccess(String username, String ip) {
		if (username != null) {
			rateLimit.reset(userKey(username));
		}
		if (ip != null) {
			rateLimit.reset(ipKey(ip));
		}
	}

	/** 是否存在未过期的登录失败记录（用于登录人机验证的自适应触发）。 */
	public boolean hasRecentFailures(String username, String ip) {
		if (username != null && rateLimit.current(userKey(username)) > 0) {
			return true;
		}
		return ip != null && rateLimit.current(ipKey(ip)) > 0;
	}

	private String userKey(String username) {
		return "login:fail:user:" + username.toLowerCase(Locale.ROOT);
	}

	private String ipKey(String ip) {
		return "login:fail:ip:" + ip;
	}

	/** 账号临时锁定异常（由锁定感知 Provider 抛出，映射为登录页错误与 423）。 */
	public static class AccountLockedException extends org.springframework.security.core.AuthenticationException {

		public AccountLockedException(String message) {
			super(message);
		}

	}

}
