package com.xcreate.usersystem.web;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * 授权同意页（SAS 授权端点 consentPage 跳转目标），提交目标为 /oauth2/authorize。
 */
@Controller
public class ConsentController {

	private final RegisteredClientRepository registeredClientRepository;

	private final SettingsService settings;

	public ConsentController(RegisteredClientRepository registeredClientRepository, SettingsService settings) {
		this.registeredClientRepository = registeredClientRepository;
		this.settings = settings;
	}

	@GetMapping("/oauth2/consent")
	public String consent(Model model, HttpServletRequest request,
			@RequestParam("client_id") String clientId,
			@RequestParam("state") String state,
			@RequestParam(value = "scope", required = false) String scope) {
		RegisteredClient client = registeredClientRepository.findByClientId(clientId);
		if (client == null) {
			return "redirect:/error";
		}
		Map<String, String> descriptions = Map.of("openid", "获取你的身份标识", "profile", "读取你的基础资料",
				"email", "读取你的邮箱地址");
		List<Map<String, String>> scopes = new ArrayList<>();
		for (String s : (scope == null ? "" : scope).split(" ")) {
			if (!s.isBlank()) {
				Map<String, String> item = new HashMap<>();
				item.put("value", s);
				item.put("text", descriptions.getOrDefault(s, s));
				scopes.add(item);
			}
		}
		model.addAttribute("clientName", client.getClientName());
		model.addAttribute("clientId", clientId);
		model.addAttribute("state", state);
		model.addAttribute("scopes", scopes);
		// SAS 同意端点要求以空格分隔的 scope 参数整体提交
		model.addAttribute("scopeString", scope == null ? "" : scope);
		model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
		return "consent";
	}

}
