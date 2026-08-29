package com.xcreate.usersystem.api;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.xcreate.usersystem.auth.email.EmailVerificationService;
import com.xcreate.usersystem.auth.external.ExternalIdentity;
import com.xcreate.usersystem.auth.external.ExternalIdentityRepository;
import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.captcha.CaptchaService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;
import com.xcreate.usersystem.user.UserRepository;
import com.xcreate.usersystem.user.UserService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 当前用户自助 API：资料、密码、邮箱验证、会话、第三方身份绑定。 */
@RestController
@RequestMapping("/api/v1/me")
@Validated
public class MeController {

	public record ProfileView(String username, String email, boolean emailVerified, String phone, String displayName,
			String avatarUrl, boolean totpEnabled, boolean mustChangePassword, boolean passwordExpired,
			Set<String> roles, Instant createdAt, Instant lastLoginAt) {

	}

	/** 仅更新展示性资料；邮箱变更有独立流程（PUT /api/v1/me/email）。 */
	public record ProfileUpdate(String phone, String displayName, String avatarUrl) {

	}

	public record PasswordChange(@NotBlank String currentPassword, @NotBlank String newPassword) {

	}

	public record EmailUpdate(@NotBlank @Email String email, String captchaId, String captchaAnswer,
			String captchaToken) {

	}

	/** 重发验证码请求体（可省略；仅启用人机验证时需要字段）。 */
	public record EmailCodeRequest(String captchaId, String captchaAnswer, String captchaToken) {

	}

	public record EmailVerification(@NotBlank String code) {

	}

	public record SessionView(String id, Instant creationTime, Instant lastAccessedTime) {

	}

	public record IdentityView(String provider, Instant createdAt) {

	}

	private final UserRepository userRepository;

	private final UserService userService;

	private final EmailVerificationService emailVerification;

	private final ExternalIdentityRepository identityRepository;

	private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;

	private final SettingsService settings;

	private final AuditService audit;

	private final RateLimitService rateLimit;

	private final StringRedisTemplate redis;

	private final CaptchaService captchaService;

	public MeController(UserRepository userRepository, UserService userService,
			EmailVerificationService emailVerification, ExternalIdentityRepository identityRepository,
			FindByIndexNameSessionRepository<? extends Session> sessionRepository, SettingsService settings,
			AuditService audit, RateLimitService rateLimit, StringRedisTemplate redis,
			CaptchaService captchaService) {
		this.userRepository = userRepository;
		this.userService = userService;
		this.emailVerification = emailVerification;
		this.identityRepository = identityRepository;
		this.sessionRepository = sessionRepository;
		this.settings = settings;
		this.audit = audit;
		this.rateLimit = rateLimit;
		this.redis = redis;
		this.captchaService = captchaService;
	}

	// ---------- 资料 ----------

	@GetMapping
	public ProfileView me(@AuthenticationPrincipal UserPrincipal principal) {
		User user = requireUser(principal);
		return new ProfileView(user.getUsername(), user.getEmail(), user.isEmailVerified(), user.getPhone(),
				user.getDisplayName(), user.getAvatarUrl(), user.isTotpEnabled(), user.isMustChangePassword(),
				userService.isPasswordExpired(user), rolesOf(user), user.getCreatedAt(), user.getLastLoginAt());
	}

	@PutMapping
	public ProfileView updateProfile(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody ProfileUpdate body) {
		User user = requireUser(principal);
		userService.updateProfile(user, null, body.phone(), body.displayName(), body.avatarUrl());
		return me(principal);
	}

	// ---------- 密码 ----------

	@PutMapping("/password")
	public ResponseEntity<Void> changePassword(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody PasswordChange body, HttpServletRequest request) {
		User user = requireUser(principal);
		userService.changePassword(user, body.currentPassword(), body.newPassword());
		// 改密后吊销其他会话（保留当前会话）
		revokeOtherSessions(user.getUsername(), currentSessionId(request));
		audit.record(AuditEvent.PASSWORD_CHANGED, user, null, request);
		return ResponseEntity.noContent().build();
	}

	// ---------- 邮箱 ----------

	/** 变更邮箱：先登记待验证邮箱并发送验证码，验证通过后才生效。 */
	@PutMapping("/email")
	public ResponseEntity<Void> requestEmailChange(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody EmailUpdate body) {
		User user = requireUser(principal);
		captchaService.verify("email-code", body.captchaId(), body.captchaAnswer(), body.captchaToken(), null);
		emailVerification.requireMailEnabled();
		emailVerification.send(user, body.email());
		redis.opsForValue().set(pendingEmailKey(user.getId()), body.email().trim(), java.time.Duration.ofMinutes(30));
		return ResponseEntity.accepted().build();
	}

	@PostMapping("/email/verification-code")
	public ResponseEntity<Void> resendEmailCode(@AuthenticationPrincipal UserPrincipal principal,
			@RequestBody(required = false) EmailCodeRequest body) {
		User user = requireUser(principal);
		captchaService.verify("email-code", body == null ? null : body.captchaId(),
				body == null ? null : body.captchaAnswer(), body == null ? null : body.captchaToken(), null);
		emailVerification.requireMailEnabled();
		String target = redis.opsForValue().get(pendingEmailKey(user.getId()));
		if (target == null) {
			emailVerification.requireEmail(user.getEmail());
			target = user.getEmail();
		}
		emailVerification.send(user, target);
		return ResponseEntity.accepted().build();
	}

	@PutMapping("/email/verification")
	public ResponseEntity<Void> verifyEmail(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody EmailVerification body, HttpServletRequest request) {
		User user = requireUser(principal);
		String pendingEmail = redis.opsForValue().get(pendingEmailKey(user.getId()));
		String target = pendingEmail != null ? pendingEmail : user.getEmail();
		emailVerification.requireEmail(target);
		emailVerification.verify(user, body.code());
		boolean changed = !target.equalsIgnoreCase(user.getEmail());
		user.setEmail(target.toLowerCase());
		user.setEmailVerified(true);
		userRepository.save(user);
		redis.delete(pendingEmailKey(user.getId()));
		audit.record(changed ? AuditEvent.EMAIL_SET : AuditEvent.EMAIL_VERIFIED, user, null, request);
		return ResponseEntity.noContent().build();
	}

	// ---------- 会话 ----------

	@GetMapping("/sessions")
	public List<SessionView> sessions(@AuthenticationPrincipal UserPrincipal principal,
			HttpServletRequest request) {
		String currentId = currentSessionId(request);
		return sessionRepository
			.findByIndexNameAndIndexValue(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME,
					principal.getUsername())
			.values()
			.stream()
			.map(s -> new SessionView(s.getId(), s.getCreationTime(), s.getLastAccessedTime()))
			.sorted((a, b) -> b.lastAccessedTime().compareTo(a.lastAccessedTime()))
			.toList();
	}

	@DeleteMapping("/sessions/{id}")
	public ResponseEntity<Void> revokeSession(@AuthenticationPrincipal UserPrincipal principal,
			@PathVariable String id, HttpServletRequest request) {
		Session session = sessionRepository.findById(id);
		if (session == null) {
			throw ApiException.notFound("会话不存在");
		}
		if (!principal.getUsername().equals(session.getAttribute(
				FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME))) {
			throw new ApiException(org.springframework.http.HttpStatus.FORBIDDEN, "无权注销该会话");
		}
		sessionRepository.deleteById(id);
		audit.record(AuditEvent.SESSION_REVOKED, principal.getId(), principal.getUsername(),
				Map.of("sessionId", id, "current", id.equals(currentSessionId(request))), request);
		return ResponseEntity.noContent().build();
	}

	// ---------- 第三方身份 ----------

	@GetMapping("/identities")
	public List<IdentityView> identities(@AuthenticationPrincipal UserPrincipal principal) {
		return identityRepository.findByUserId(principal.getId())
			.stream()
			.map(i -> new IdentityView(i.getProvider(), i.getCreatedAt()))
			.toList();
	}

	@DeleteMapping("/identities/{provider}")
	@Transactional
	public ResponseEntity<Void> unbindIdentity(@AuthenticationPrincipal UserPrincipal principal,
			@PathVariable String provider, HttpServletRequest request) {
		User user = requireUser(principal);
		ExternalIdentity identity = identityRepository.findByUserId(user.getId())
			.stream()
			.filter(i -> i.getProvider().equals(provider))
			.findFirst()
			.orElseThrow(() -> ApiException.notFound("未绑定该第三方账号"));
		identityRepository.delete(identity);
		audit.record(AuditEvent.IDENTITY_UNBOUND, user, Map.of("provider", provider), request);
		return ResponseEntity.noContent().build();
	}

	// ---------- 内部 ----------

	private User requireUser(UserPrincipal principal) {
		return userRepository.findById(principal.getId()).orElseThrow(() -> ApiException.notFound("用户不存在"));
	}

	private Set<String> rolesOf(User user) {
		return user.getRoles().stream().map(r -> r.getCode()).collect(java.util.stream.Collectors.toUnmodifiableSet());
	}

	private String currentSessionId(HttpServletRequest request) {
		return request.getSession(false) == null ? null : request.getSession().getId();
	}

	private void revokeOtherSessions(String username, String keepSessionId) {
		sessionRepository
			.findByIndexNameAndIndexValue(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME, username)
			.values()
			.stream()
			.filter(s -> !s.getId().equals(keepSessionId))
			.forEach(s -> sessionRepository.deleteById(s.getId()));
	}

	private String pendingEmailKey(Long userId) {
		return "email:pending:" + userId;
	}

}
