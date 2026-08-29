package com.xcreate.usersystem.api;

import com.xcreate.usersystem.common.captcha.CaptchaService;
import com.xcreate.usersystem.common.web.ClientInfo;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 人机验证：前端配置探测与挑战发放（公共端点）。 */
@RestController
@RequestMapping("/api/v1/captcha")
public class CaptchaController {

	private final CaptchaService captchaService;

	public CaptchaController(CaptchaService captchaService) {
		this.captchaService = captchaService;
	}

	/** 当前提供方、需要验证的操作与登录模式。 */
	@GetMapping("/config")
	public CaptchaService.CaptchaConfig config() {
		return captchaService.config();
	}

	/** 获取验证挑战：内置返回图片 data URI；云端返回 siteKey；未启用返回 provider=NONE。 */
	@GetMapping("/challenge")
	public CaptchaService.CaptchaChallenge challenge(HttpServletRequest request) {
		return captchaService.challenge(ClientInfo.ip(request));
	}

}
