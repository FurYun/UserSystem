package com.xcreate.usersystem.web;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.xcreate.usersystem.auth.external.DbClientRegistrationRepository;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/** 登录页。 */
@Controller
public class LoginController {

	private final SettingsService settings;

	private final DbClientRegistrationRepository clientRegistrations;

	public LoginController(SettingsService settings, DbClientRegistrationRepository clientRegistrations) {
		this.settings = settings;
		this.clientRegistrations = clientRegistrations;
	}

	@GetMapping("/login")
	public String login(Model model, @RequestParam(value = "error", required = false) String error,
			@RequestParam(value = "logout", required = false) String logout,
			@RequestParam(value = "username", required = false) String username) {
		model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
		model.addAttribute("registrationEnabled", settings.getBool(SettingKey.GENERAL_REGISTRATION_ENABLED));
		model.addAttribute("error", error);
		model.addAttribute("logout", logout != null);
		model.addAttribute("username", username == null ? "" : username);
		model.addAttribute("providers", enabledProviders());
		return "login";
	}

	private List<Map<String, String>> enabledProviders() {
		List<Map<String, String>> providers = new ArrayList<>();
		if (clientRegistrations.isEnabled("github")) {
			providers.add(Map.of("id", "github", "label", "GitHub"));
		}
		if (clientRegistrations.isEnabled("google")) {
			providers.add(Map.of("id", "google", "label", "Google"));
		}
		return providers;
	}

}
