package com.xcreate.usersystem.auth.login;

import java.io.IOException;

import com.xcreate.usersystem.auth.totp.TotpService;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;
import com.xcreate.usersystem.user.UserRepository;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Component;

/**
 * 登录成功（表单/第三方）统一处理：需要 TOTP 时先挂起会话进入第二步，否则完成登录。
 */
@Component
public class LoginSuccessHandler implements AuthenticationSuccessHandler {

	private final UserRepository userRepository;

	private final TotpPendingSession pendingSession;

	private final TotpService totpService;

	private final PostLoginProcessor postLoginProcessor;

	private final RequestCache requestCache = new HttpSessionRequestCache();

	public LoginSuccessHandler(UserRepository userRepository, TotpPendingSession pendingSession,
			TotpService totpService, PostLoginProcessor postLoginProcessor) {
		this.userRepository = userRepository;
		this.pendingSession = pendingSession;
		this.totpService = totpService;
		this.postLoginProcessor = postLoginProcessor;
	}

	@Override
	public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
			Authentication authentication) throws IOException {
		if (!(authentication.getPrincipal() instanceof UserPrincipal principal)) {
			response.sendRedirect("/");
			return;
		}
		User user = userRepository.findById(principal.getId()).orElseThrow();
		boolean isAdmin = authentication.getAuthorities().stream()
			.anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
		if (user.isTotpEnabled() || totpService.isRequiredFor(user, isAdmin)) {
			pendingSession.start(request, response, user);
			response.sendRedirect(user.isTotpEnabled() ? "/login/totp" : "/login/totp-setup");
			return;
		}
		finish(request, response, user);
	}

	public void finish(HttpServletRequest request, HttpServletResponse response, User user) throws IOException {
		postLoginProcessor.process(user, request);
		SavedRequest saved = requestCache.getRequest(request, response);
		if (saved != null) {
			requestCache.removeRequest(request, response);
			response.sendRedirect(saved.getRedirectUrl());
			return;
		}
		response.sendRedirect("/");
	}

}
