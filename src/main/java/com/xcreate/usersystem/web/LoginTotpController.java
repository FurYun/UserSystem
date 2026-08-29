package com.xcreate.usersystem.web;

import java.io.IOException;
import java.util.List;

import com.xcreate.usersystem.auth.login.LoginSuccessHandler;
import com.xcreate.usersystem.auth.login.TotpPendingSession;
import com.xcreate.usersystem.auth.totp.TotpService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserRepository;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * 两步验证登录页：/login/totp 输入动态码；/login/totp-setup 为策略强制时首次绑定（展示二维码）。
 */
@Controller
public class LoginTotpController {

	/** 一次性展示的恢复码放在短时会话属性中，展示后立即清除。 */
	public static final String RECOVERY_CODES_KEY = "US_TOTP_RECOVERY_CODES";

	private final TotpPendingSession pendingSession;

	private final TotpService totpService;

	private final UserRepository userRepository;

	private final SettingsService settings;

	private final LoginSuccessHandler loginSuccessHandler;

	public LoginTotpController(TotpPendingSession pendingSession, TotpService totpService,
			UserRepository userRepository, SettingsService settings, LoginSuccessHandler loginSuccessHandler) {
		this.pendingSession = pendingSession;
		this.totpService = totpService;
		this.userRepository = userRepository;
		this.settings = settings;
		this.loginSuccessHandler = loginSuccessHandler;
	}

	@GetMapping("/login/totp")
	public String totpPage(Model model, HttpServletRequest request) {
		if (pendingSession.resolve(request) == null) {
			return "redirect:/login";
		}
		model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
		return "login-totp";
	}

	@PostMapping("/login/totp")
	public String verifyTotp(Model model, HttpServletRequest request, HttpServletResponse response,
			@RequestParam("code") String code) throws IOException {
		TotpPendingSession.Pending pending = pendingSession.resolve(request);
		if (pending == null) {
			return "redirect:/login";
		}
		User user = userRepository.findById(pending.userId()).orElse(null);
		if (user == null || !user.isTotpEnabled()) {
			pendingSession.clear(request);
			return "redirect:/login";
		}
		try {
			totpService.verifyLoginCode(user, code);
		}
		catch (ApiException ex) {
			model.addAttribute("error", ex.getBody().getDetail());
			model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
			return "login-totp";
		}
		pendingSession.complete(request, response, user);
		loginSuccessHandler.finish(request, response, user);
		return null;
	}

	@GetMapping("/login/totp-setup")
	public String setupPage(Model model, HttpServletRequest request) {
		TotpPendingSession.Pending pending = pendingSession.resolve(request);
		if (pending == null) {
			return "redirect:/login";
		}
		User user = userRepository.findById(pending.userId()).orElse(null);
		if (user == null || user.isTotpEnabled()) {
			return "redirect:/login";
		}
		TotpService.SetupResult setup = totpService.beginSetup(user);
		model.addAttribute("qrImage", setup.qrImage());
		model.addAttribute("secret", setup.secret());
		model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
		return "login-totp-setup";
	}

	@PostMapping("/login/totp-setup")
	public String setupConfirm(Model model, HttpServletRequest request, HttpServletResponse response,
			@RequestParam("code") String code) throws IOException {
		TotpPendingSession.Pending pending = pendingSession.resolve(request);
		if (pending == null) {
			return "redirect:/login";
		}
		User user = userRepository.findById(pending.userId()).orElse(null);
		if (user == null || user.isTotpEnabled()) {
			return "redirect:/login";
		}
		try {
			List<String> codes = totpService.enable(user, code);
			userRepository.save(user);
			request.getSession().setAttribute(RECOVERY_CODES_KEY, codes);
		}
		catch (ApiException ex) {
			model.addAttribute("error", ex.getBody().getDetail());
			return setupPage(model, request);
		}
		pendingSession.complete(request, response, user);
		response.sendRedirect("/login/totp/recovery-codes");
		return null;
	}

	@GetMapping("/login/totp/recovery-codes")
	public String recoveryCodesPage(Model model, HttpServletRequest request) {
		var session = request.getSession(false);
		Object codes = session == null ? null : session.getAttribute(RECOVERY_CODES_KEY);
		if (codes == null) {
			return "redirect:/login";
		}
		session.removeAttribute(RECOVERY_CODES_KEY);
		model.addAttribute("codes", codes);
		model.addAttribute("siteName", settings.getString(SettingKey.GENERAL_SITE_NAME));
		return "login-totp-recovery";
	}

}
