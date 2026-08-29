package com.xcreate.usersystem.auth.login;

import com.xcreate.usersystem.common.web.ClientInfo;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/**
 * 包装 DaoAuthenticationProvider：认证前检查账号/IP 是否被锁定，失败时记录计数，成功时清零。
 */
public class LockoutAwareAuthenticationProvider implements AuthenticationProvider {

	private final AuthenticationProvider delegate;

	private final LoginAttemptService attempts;

	public LockoutAwareAuthenticationProvider(AuthenticationProvider delegate, LoginAttemptService attempts) {
		this.delegate = delegate;
		this.attempts = attempts;
	}

	@Override
	public Authentication authenticate(Authentication authentication) throws AuthenticationException {
		HttpServletRequest request = currentRequest();
		String username = authentication.getName();
		String ip = request != null ? ClientInfo.ip(request) : null;
		attempts.assertAllowed(username, ip);
		try {
			Authentication result = delegate.authenticate(authentication);
			attempts.recordSuccess(username, ip);
			return result;
		}
		catch (AuthenticationException ex) {
			attempts.recordFailure(username, ip);
			throw ex;
		}
	}

	@Override
	public boolean supports(Class<?> authentication) {
		return delegate.supports(authentication);
	}

	private HttpServletRequest currentRequest() {
		if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
			return attributes.getRequest();
		}
		return null;
	}

}
