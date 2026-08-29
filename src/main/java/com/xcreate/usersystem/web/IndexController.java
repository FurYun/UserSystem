package com.xcreate.usersystem.web;

import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.UserPrincipal;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/** 登录后的占位首页：展示当前用户与入口。 */
@Controller
public class IndexController {

	private final SettingsService settings;

	public IndexController(SettingsService settings) {
		this.settings = settings;
	}

	@GetMapping("/")
	public String index(Model model, @AuthenticationPrincipal UserPrincipal principal) {
		model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
		model.addAttribute("username", principal == null ? null : principal.getUsername());
		return "index";
	}

}
