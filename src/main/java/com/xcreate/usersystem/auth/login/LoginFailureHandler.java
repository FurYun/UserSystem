package com.xcreate.usersystem.auth.login;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.stereotype.Component;

/** 登录失败处理：审计 + 友好错误提示。 */
@Component
public class LoginFailureHandler implements AuthenticationFailureHandler {

	private final AuditService audit;

	public LoginFailureHandler(AuditService audit) {
		this.audit = audit;
	}

	@Override
	public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
			AuthenticationException exception) throws IOException {
		String username = request.getParameter("username");
		String reason = describe(exception);
		audit.record(AuditEvent.LOGIN_FAILURE, null, username,
				Map.of("reason", reason, "kind", exception.getClass().getSimpleName()), request);
		String code = switch (reason) {
			case "locked" -> "locked";
			case "disabled" -> "disabled";
			case "oauth2" -> "oauth2";
			default -> "bad_credentials";
		};
		String target = "/login?error=" + code;
		if (username != null && !username.isBlank()) {
			target += "&username=" + URLEncoder.encode(username, StandardCharsets.UTF_8);
		}
		response.sendRedirect(target);
	}

	private String describe(AuthenticationException exception) {
		if (exception instanceof LoginAttemptService.AccountLockedException || exception instanceof LockedException) {
			return "locked";
		}
		if (exception instanceof DisabledException) {
			return "disabled";
		}
		if (exception instanceof OAuth2AuthenticationException) {
			return "oauth2";
		}
		return "bad_credentials";
	}

}
