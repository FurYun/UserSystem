package com.xcreate.usersystem.api;

import com.xcreate.usersystem.auth.password.PasswordResetService;
import com.xcreate.usersystem.common.captcha.CaptchaService;
import com.xcreate.usersystem.common.web.ClientInfo;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 找回密码：请求验证码 + 完成重置。响应恒定，不暴露账号是否存在（防枚举）。 */
@RestController
@RequestMapping("/api/v1")
@Validated
public class PasswordResetController {

	public record ResetRequest(@NotBlank @Email String email, String captchaId, String captchaAnswer,
			String captchaToken) {

	}

	public record ResetCompletion(@NotBlank @Email String email, @NotBlank String code,
			@NotBlank String newPassword) {

	}

	private final PasswordResetService passwordResetService;

	private final CaptchaService captchaService;

	public PasswordResetController(PasswordResetService passwordResetService, CaptchaService captchaService) {
		this.passwordResetService = passwordResetService;
		this.captchaService = captchaService;
	}

	@PostMapping("/password-reset-requests")
	public ResponseEntity<Void> request(@Validated @RequestBody ResetRequest body, HttpServletRequest request) {
		captchaService.verify("password-reset", body.captchaId(), body.captchaAnswer(), body.captchaToken(),
				ClientInfo.ip(request));
		passwordResetService.request(body.email(), ClientInfo.ip(request));
		return ResponseEntity.accepted().build();
	}

	@PostMapping("/password-resets")
	public ResponseEntity<Void> reset(@Validated @RequestBody ResetCompletion body) {
		passwordResetService.reset(body.email(), body.code(), body.newPassword());
		return ResponseEntity.noContent().build();
	}

}
