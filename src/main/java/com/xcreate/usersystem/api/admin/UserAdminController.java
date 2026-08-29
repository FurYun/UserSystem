package com.xcreate.usersystem.api.admin;

import java.net.URI;
import java.util.Map;
import java.util.Set;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.common.web.PageResponse;
import com.xcreate.usersystem.session.SessionRevoker;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;
import com.xcreate.usersystem.user.UserRepository;
import com.xcreate.usersystem.user.UserService;
import com.xcreate.usersystem.user.UserStatus;
import com.xcreate.usersystem.user.Role;
import com.xcreate.usersystem.user.RoleRepository;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** 管理端：用户管理 /api/v1/admin/users。 */
@RestController
@RequestMapping("/api/v1/admin")
@Validated
public class UserAdminController {

	public record UserSummary(Long id, String username, String email, boolean emailVerified, String displayName,
			UserStatus status, boolean totpEnabled, Set<String> roles, java.time.Instant createdAt,
			java.time.Instant lastLoginAt) {

	}

	public record CreateUserRequest(@NotBlank @Size(min = 3, max = 100) String username, String email,
			String password, Set<String> roles) {

	}

	public record UpdateUserRequest(String email, String phone, String displayName, Set<String> roles) {

	}

	public record StatusRequest(UserStatus status) {

	}

	public record ResetPasswordRequest(String password) {

	}

	public record UserDetail(UserSummary summary, String phone, String avatarUrl, boolean mustChangePassword,
			java.time.Instant passwordChangedAt, java.time.Instant lastLoginAt) {

	}

	private final UserRepository userRepository;

	private final UserService userService;

	private final RoleRepository roleRepository;

	private final AuditService audit;

	private final RateLimitService rateLimit;

	private final SessionRevoker sessionRevoker;

	public UserAdminController(UserRepository userRepository, UserService userService,
			RoleRepository roleRepository, AuditService audit, RateLimitService rateLimit,
			SessionRevoker sessionRevoker) {
		this.userRepository = userRepository;
		this.userService = userService;
		this.roleRepository = roleRepository;
		this.audit = audit;
		this.rateLimit = rateLimit;
		this.sessionRevoker = sessionRevoker;
	}

	@GetMapping("/users")
	public PageResponse<UserSummary> list(@RequestParam(defaultValue = "0") int page,
			@RequestParam(defaultValue = "20") int size,
			@RequestParam(required = false) String keyword,
			@RequestParam(required = false) UserStatus status) {
		return PageResponse.of(userService.search(keyword, status, page, Math.min(size, 100))
			.map(this::toSummary));
	}

	@GetMapping("/users/{id}")
	public UserDetail detail(@PathVariable Long id) {
		User user = userRepository.findById(id).orElseThrow(() -> ApiException.notFound("用户不存在"));
		return new UserDetail(toSummary(user), user.getPhone(), user.getAvatarUrl(), user.isMustChangePassword(),
				user.getPasswordChangedAt(), user.getLastLoginAt());
	}

	/** 创建响应：generatedPassword 仅在未显式指定密码时返回一次。 */
	public record CreateUserResponse(UserSummary user, String generatedPassword) {

	}

	@PostMapping("/users")
	public ResponseEntity<CreateUserResponse> create(@Validated @RequestBody CreateUserRequest body,
			@AuthenticationPrincipal UserPrincipal actor) {
		UserService.CreatedUser created = userService.adminCreate(body.username(), body.email(), body.password(),
				body.roles());
		return ResponseEntity.status(HttpStatus.CREATED)
			.location(URI.create("/api/v1/admin/users/" + created.user().getId()))
			.body(new CreateUserResponse(toSummary(created.user()), created.generatedPassword()));
	}

	@PutMapping("/users/{id}")
	public UserDetail update(@PathVariable Long id, @Validated @RequestBody UpdateUserRequest body) {
		userService.adminUpdate(id, body.email(), body.phone(), body.displayName(), body.roles());
		return detail(id);
	}

	@PutMapping("/users/{id}/status")
	public ResponseEntity<Void> changeStatus(@PathVariable Long id, @Validated @RequestBody StatusRequest body,
			@AuthenticationPrincipal UserPrincipal actor) {
		if (body.status() == null) {
			throw ApiException.badRequest("status 不能为空");
		}
		User user = userRepository.findById(id).orElseThrow(() -> ApiException.notFound("用户不存在"));
		userService.changeStatus(actor == null ? null : asUser(actor), id, body.status());
		if (body.status() != UserStatus.ACTIVE) {
			sessionRevoker.revokeAllByUsername(user.getUsername());
		}
		return ResponseEntity.noContent().build();
	}

	@PostMapping("/users/{id}/password")
	public ResponseEntity<Map<String, Object>> resetPassword(@PathVariable Long id,
			@Validated @RequestBody ResetPasswordRequest body) {
		User user = userRepository.findById(id).orElseThrow(() -> ApiException.notFound("用户不存在"));
		String generated = userService.adminResetPassword(id, body.password());
		sessionRevoker.revokeAllByUsername(user.getUsername());
		return ResponseEntity.status(HttpStatus.CREATED)
			.body(Map.of("generatedPassword", generated == null ? "" : generated, "mustChangePassword",
					user.isMustChangePassword()));
	}

	@DeleteMapping("/users/{id}")
	public ResponseEntity<Void> delete(@PathVariable Long id, @AuthenticationPrincipal UserPrincipal actor) {
		User user = userRepository.findById(id).orElseThrow(() -> ApiException.notFound("用户不存在"));
		userService.adminDelete(actor == null ? null : asUser(actor), id);
		sessionRevoker.revokeAllByUsername(user.getUsername());
		return ResponseEntity.noContent().build();
	}

	@GetMapping("/roles")
	public Object roles() {
		return roleRepository.findAll().stream().map(r -> Map.of("code", r.getCode(), "name", r.getName())).toList();
	}

	private UserSummary toSummary(User user) {
		return new UserSummary(user.getId(), user.getUsername(), user.getEmail(), user.isEmailVerified(),
				user.getDisplayName(), user.getStatus(), user.isTotpEnabled(),
				user.getRoles().stream().map(Role::getCode)
					.collect(java.util.stream.Collectors.toUnmodifiableSet()),
				user.getCreatedAt(), user.getLastLoginAt());
	}

	private User asUser(UserPrincipal principal) {
		return userRepository.findById(principal.getId()).orElseThrow();
	}

}
