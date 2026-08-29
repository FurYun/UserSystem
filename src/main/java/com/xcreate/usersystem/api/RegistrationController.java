package com.xcreate.usersystem.api;

import java.net.URI;
import java.util.Map;

import com.xcreate.usersystem.auth.email.EmailVerificationService;
import com.xcreate.usersystem.common.captcha.CaptchaService;
import com.xcreate.usersystem.common.web.ClientInfo;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 自助注册：POST /api/v1/registrations（受 general.registration.enabled 配置控制）。 */
@RestController
@RequestMapping("/api/v1")
@Validated
public class RegistrationController {

	public record RegistrationRequest(@NotBlank @Size(min = 3, max = 100) @Pattern(
			regexp = "^[A-Za-z0-9_.-]+$", message = "仅允许字母、数字、点、下划线和连字符") String username,
			@Email String email, @NotBlank @Size(max = 200) String password, String captchaId,
			String captchaAnswer, String captchaToken) {

	}

	private final UserService userService;

	private final EmailVerificationService emailVerification;

	private final SettingsService settings;

	private final CaptchaService captchaService;

	public RegistrationController(UserService userService, EmailVerificationService emailVerification,
			SettingsService settings, CaptchaService captchaService) {
		this.userService = userService;
		this.emailVerification = emailVerification;
		this.settings = settings;
		this.captchaService = captchaService;
	}

	@PostMapping("/registrations")
	public ResponseEntity<Map<String, Object>> register(@Validated @RequestBody RegistrationRequest body,
			HttpServletRequest request) {
		captchaService.verify("register", body.captchaId(), body.captchaAnswer(), body.captchaToken(),
				ClientInfo.ip(request));
		User user = userService.register(body.username(), body.email(), body.password());
		if (user.getEmail() != null && settings.getBool(SettingKey.MAIL_ENABLED)) {
			try {
				emailVerification.send(user, user.getEmail());
			}
			catch (Exception ignored) {
				// 发送失败不阻断注册；用户可稍后自行重新发送
			}
		}
		return ResponseEntity.status(HttpStatus.CREATED)
			.location(URI.create("/api/v1/users/" + user.getId()))
			.body(Map.of("id", user.getId(), "username", user.getUsername(), "emailVerified",
					user.isEmailVerified()));
	}

}
