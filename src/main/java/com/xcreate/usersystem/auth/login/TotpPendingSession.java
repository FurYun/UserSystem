package com.xcreate.usersystem.auth.login;

import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;

import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;
import com.xcreate.usersystem.user.UserAuthorities;
import com.xcreate.usersystem.user.UserRepository;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;

/**
 * 两步验证（TOTP）登录中间态：密码/第三方认证通过后，先挂起会话，验证动态码后才真正建立安全上下文。
 * 挂起态 5 分钟有效；期间不持有 SecurityContext，未完成第二步无法访问受保护资源。
 * 会话中仅存 userId + 时间戳（可序列化），权限在完成时重新加载。
 */
@Service
public class TotpPendingSession {

	public static final String SESSION_KEY = "US_TOTP_PENDING";

	private static final Duration PENDING_TTL = Duration.ofMinutes(5);

	private final UserRepository userRepository;

	private final UserAuthorities userAuthorities;

	public TotpPendingSession(UserRepository userRepository, UserAuthorities userAuthorities) {
		this.userRepository = userRepository;
		this.userAuthorities = userAuthorities;
	}

	public record Pending(Long userId, Instant issuedAt) implements Serializable {

		public boolean isExpired() {
			return issuedAt.isBefore(Instant.now().minus(PENDING_TTL));
		}

	}

	/** 把已通过的认证降级为挂起态（清除安全上下文），返回挂起信息。 */
	public Pending start(HttpServletRequest request, HttpServletResponse response, User user) {
		Pending pending = new Pending(user.getId(), Instant.now());
		request.getSession(true).setAttribute(SESSION_KEY, pending);
		SecurityContextHolder.setContext(SecurityContextHolder.createEmptyContext());
		HttpSession session = request.getSession(false);
		if (session != null) {
			session.removeAttribute("SPRING_SECURITY_CONTEXT");
		}
		return pending;
	}

	/** 读取挂起态（过期即清除并返回 null）。 */
	public Pending resolve(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		if (session == null) {
			return null;
		}
		Object value = session.getAttribute(SESSION_KEY);
		if (!(value instanceof Pending pending)) {
			return null;
		}
		if (pending.isExpired()) {
			session.removeAttribute(SESSION_KEY);
			return null;
		}
		return pending;
	}

	public void clear(HttpServletRequest request) {
		HttpSession session = request.getSession(false);
		if (session != null) {
			session.removeAttribute(SESSION_KEY);
		}
	}

	/** 挂起态校验通过后，正式建立安全上下文。 */
	public Authentication complete(HttpServletRequest request, HttpServletResponse response, User user) {
		UserPrincipal principal = UserPrincipal.from(user, userAuthorities.of(user));
		UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(principal, null,
				principal.getAuthorities());
		SecurityContextHolder.getContext().setAuthentication(auth);
		new org.springframework.security.web.context.HttpSessionSecurityContextRepository()
			.saveContext(SecurityContextHolder.getContext(), request, response);
		clear(request);
		return auth;
	}

}
