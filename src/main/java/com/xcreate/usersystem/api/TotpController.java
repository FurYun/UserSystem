package com.xcreate.usersystem.api;

import java.util.List;
import java.util.Map;

import com.xcreate.usersystem.auth.totp.TotpService;
import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;
import com.xcreate.usersystem.user.UserRepository;
import com.xcreate.usersystem.user.UserService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.NotBlank;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 当前用户 TOTP 管理：/api/v1/me/totp。 */
@RestController
@RequestMapping("/api/v1/me/totp")
@Validated
public class TotpController {

	public record PasswordConfirm(@NotBlank String password) {

	}

	public record EnableRequest(@NotBlank String code) {

	}

	public record DisableRequest(@NotBlank String password, @NotBlank String code) {

	}

	private final TotpService totpService;

	private final UserRepository userRepository;

	private final UserService userService;

	private final PasswordEncoder passwordEncoder;

	private final AuditService audit;

	public TotpController(TotpService totpService, UserRepository userRepository, UserService userService,
			PasswordEncoder passwordEncoder, AuditService audit) {
		this.totpService = totpService;
		this.userRepository = userRepository;
		this.userService = userService;
		this.passwordEncoder = passwordEncoder;
		this.audit = audit;
	}

	@GetMapping
	public Map<String, Boolean> status(@AuthenticationPrincipal UserPrincipal principal) {
		return Map.of("enabled", requireUser(principal).isTotpEnabled());
	}

	/** 第一步：确认当前密码后生成待验证密钥（含二维码）。 */
	@PostMapping("/secret")
	public TotpService.SetupResult beginSetup(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody PasswordConfirm body) {
		User user = requireUser(principal);
		requirePasswordMatch(user, body.password());
		return totpService.beginSetup(user);
	}

	/** 第二步：动态码确认并启用，返回一次性恢复码。 */
	@PutMapping
	public ResponseEntity<List<String>> enable(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody EnableRequest body, HttpServletRequest request) {
		User user = requireUser(principal);
		List<String> recoveryCodes = totpService.enable(user, body.code());
		userRepository.save(user);
		audit.record(AuditEvent.TOTP_ENABLED, user, null, request);
		return ResponseEntity.status(HttpStatus.CREATED).body(recoveryCodes);
	}

	/** 停用：需当前密码 + 动态码（或恢复码）双重确认。 */
	@DeleteMapping
	@Transactional
	public ResponseEntity<Void> disable(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody DisableRequest body, HttpServletRequest request) {
		User user = requireUser(principal);
		requirePasswordMatch(user, body.password());
		totpService.verifyLoginCode(user, body.code());
		totpService.disable(user);
		userRepository.save(user);
		audit.record(AuditEvent.TOTP_DISABLED, user, null, request);
		return ResponseEntity.noContent().build();
	}

	/** 重新生成恢复码：需当前密码 + 动态码。 */
	@PostMapping("/recovery-codes")
	public ResponseEntity<List<String>> regenerate(@AuthenticationPrincipal UserPrincipal principal,
			@Validated @RequestBody DisableRequest body, HttpServletRequest request) {
		User user = requireUser(principal);
		if (!user.isTotpEnabled()) {
			throw ApiException.conflict("尚未启用两步验证");
		}
		requirePasswordMatch(user, body.password());
		totpService.verifyLoginCode(user, body.code());
		List<String> codes = totpService.regenerateRecoveryCodes(user);
		audit.record(AuditEvent.TOTP_RECOVERY_REGENERATED, user, null, request);
		return ResponseEntity.status(HttpStatus.CREATED).body(codes);
	}

	private User requireUser(UserPrincipal principal) {
		return userRepository.findById(principal.getId()).orElseThrow(() -> ApiException.notFound("用户不存在"));
	}

	private void requirePasswordMatch(User user, String password) {
		if (!passwordEncoder.matches(password, user.getPasswordHash())) {
			throw ApiException.badRequest("密码不正确");
		}
	}

}
