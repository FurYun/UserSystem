package com.xcreate.usersystem.api;

import java.util.Map;
import java.util.Set;

import com.xcreate.usersystem.auth.login.LoginAttemptService;
import com.xcreate.usersystem.auth.login.PostLoginProcessor;
import com.xcreate.usersystem.auth.login.TotpPendingSession;
import com.xcreate.usersystem.auth.totp.TotpService;
import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.captcha.CaptchaService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.web.ClientInfo;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;
import com.xcreate.usersystem.user.UserRepository;
import com.xcreate.usersystem.user.UserAuthorities;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.constraints.NotBlank;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 会话资源：POST /api/v1/session 登录（API 方式）、GET 当前会话、DELETE 登出、
 * POST /api/v1/session/verification 完成 TOTP 第二步。
 */
@RestController
@RequestMapping("/api/v1")
@Validated
public class SessionController {

	public record LoginRequest(@NotBlank String username, @NotBlank String password, String captchaId,
			String captchaAnswer, String captchaToken) {

	}

	public record VerificationRequest(@NotBlank String code) {

	}

	public record SessionView(String username, Long userId, Set<String> roles, boolean totpRequired) {

	}

	private final AuthenticationManager authenticationManager;

	private final UserRepository userRepository;

	private final UserAuthorities userAuthorities;

	private final TotpPendingSession pendingSession;

	private final TotpService totpService;

	private final PostLoginProcessor postLoginProcessor;

	private final AuditService audit;

	private final CaptchaService captchaService;

	public SessionController(AuthenticationManager authenticationManager, UserRepository userRepository,
			UserAuthorities userAuthorities, TotpPendingSession pendingSession, TotpService totpService,
			PostLoginProcessor postLoginProcessor, AuditService audit, CaptchaService captchaService) {
		this.authenticationManager = authenticationManager;
		this.userRepository = userRepository;
		this.userAuthorities = userAuthorities;
		this.pendingSession = pendingSession;
		this.totpService = totpService;
		this.postLoginProcessor = postLoginProcessor;
		this.audit = audit;
		this.captchaService = captchaService;
	}

	@PostMapping("/session")
	public ResponseEntity<Map<String, String>> login(@Validated @RequestBody LoginRequest body,
			HttpServletRequest request, HttpServletResponse response) {
		captchaService.verifyForLogin(body.username(), ClientInfo.ip(request), body.captchaId(),
				body.captchaAnswer(), body.captchaToken());
		Authentication authentication;
		try {
			authentication = authenticationManager
				.authenticate(new UsernamePasswordAuthenticationToken(body.username(), body.password()));
		}
		catch (LoginAttemptService.AccountLockedException | LockedException ex) {
			audit.record(AuditEvent.LOGIN_FAILURE, null, body.username(), Map.of("reason", "locked"),
					request);
			throw ApiException.locked(ex.getMessage());
		}
		catch (DisabledException ex) {
			audit.record(AuditEvent.LOGIN_FAILURE, null, body.username(), Map.of("reason", "disabled"),
					request);
			throw new ApiException(HttpStatus.FORBIDDEN, "账号已被禁用");
		}
		catch (AuthenticationException ex) {
			audit.record(AuditEvent.LOGIN_FAILURE, null, body.username(), Map.of("reason", "bad_credentials"),
					request);
			throw new ApiException(HttpStatus.UNAUTHORIZED, "用户名或密码错误");
		}
		UserPrincipal principal = (UserPrincipal) authentication.getPrincipal();
		User user = userRepository.findById(principal.getId()).orElseThrow();
		boolean isAdmin = authentication.getAuthorities().stream().anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
		if (user.isTotpEnabled() || totpService.isRequiredFor(user, isAdmin)) {
			pendingSession.start(request, response, user);
			String status = user.isTotpEnabled() ? "TOTP_REQUIRED" : "TOTP_SETUP_REQUIRED";
			return ResponseEntity.accepted().body(Map.of("status", status));
		}
		pendingSession.complete(request, response, user);
		postLoginProcessor.process(user, request);
		return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("status", "ACTIVE"));
	}

	@PostMapping("/session/verification")
	public ResponseEntity<Map<String, String>> verify(@Validated @RequestBody VerificationRequest body,
			HttpServletRequest request, HttpServletResponse response) {
		TotpPendingSession.Pending pending = pendingSession.resolve(request);
		if (pending == null) {
			throw ApiException.conflict("没有待验证的登录会话");
		}
		User user = userRepository.findById(pending.userId()).orElseThrow();
		if (!user.isTotpEnabled()) {
			// 强制策略下未绑定：走页面绑定流程，API 不直接创建会话
			throw ApiException.conflict("请先绑定两步验证器（访问 /login/totp-setup）");
		}
		totpService.verifyLoginCode(user, body.code());
		pendingSession.complete(request, response, user);
		postLoginProcessor.process(user, request);
		return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("status", "ACTIVE"));
	}

	@GetMapping("/session")
	public Map<String, Object> current() {
		Authentication auth = SecurityContextHolder.getContext().getAuthentication();
		if (auth == null || !(auth.getPrincipal() instanceof UserPrincipal principal)) {
			throw new ApiException(HttpStatus.UNAUTHORIZED, "未登录");
		}
		Set<String> roles = auth.getAuthorities().stream().map(GrantedAuthority::getAuthority)
			.map(a -> a.replaceFirst("^ROLE_", ""))
			.collect(java.util.stream.Collectors.toUnmodifiableSet());
		return Map.of("username", principal.getUsername(), "userId", principal.getId(), "roles", roles);
	}

	@DeleteMapping("/session")
	public ResponseEntity<Void> logout(HttpServletRequest request, HttpServletResponse response) {
		Authentication auth = SecurityContextHolder.getContext().getAuthentication();
		if (auth != null) {
			new SecurityContextLogoutHandler().logout(request, response, auth);
		}
		return ResponseEntity.noContent().build();
	}

	/** 前端获取 CSRF token（同时由 CsrfCookieFilter 写出 XSRF-TOKEN Cookie）。 */
	@GetMapping("/csrf")
	public Map<String, String> csrf(CsrfToken token) {
		return Map.of("token", token.getToken(), "headerName", token.getHeaderName(), "parameterName",
				token.getParameterName());
	}

}
