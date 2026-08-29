package com.xcreate.usersystem.web;

import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * 设备授权验证页（RFC 8628）。GET 展示输入/确认页；
 * POST /oauth2/device_verification 由 Spring Authorization Server 过滤器处理。
 */
@Controller
public class DeviceVerificationController {

	private final SettingsService settings;

	public DeviceVerificationController(SettingsService settings) {
		this.settings = settings;
	}

	@GetMapping("/oauth2/device_verification")
	public String deviceVerification(Model model,
			@RequestParam(value = "user_code", required = false) String userCode,
			@RequestParam(value = "approved", required = false) String approved) {
		model.addAttribute("userCode", userCode);
		model.addAttribute("approved", approved != null);
		model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
		return "device-verification";
	}

}
