package com.xcreate.usersystem.mail;

import java.util.Map;

import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.User;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

import jakarta.mail.internet.MimeMessage;

/** 邮件发送：Thymeleaf 模板渲染 + 异步投递。 */
@Service
public class MailService {

	private static final Logger log = LoggerFactory.getLogger(MailService.class);

	public static final String TEMPLATE_CODE = "mail/code";

	public static final String TEMPLATE_NEW_DEVICE = "mail/new-device";

	private final DynamicMailSender dynamicSender;

	private final TemplateEngine templateEngine;

	private final SettingsService settings;

	public MailService(DynamicMailSender dynamicSender,
			@Qualifier("templateEngine") TemplateEngine templateEngine, SettingsService settings) {
		this.dynamicSender = dynamicSender;
		this.templateEngine = templateEngine;
		this.settings = settings;
	}

	public boolean isEnabled() {
		return dynamicSender.isEnabled();
	}

	@Async
	public void sendVerificationCode(String to, String code, int ttlMinutes) {
		send(TEMPLATE_CODE, to, "邮箱验证码", Map.of("code", code, "ttlMinutes", ttlMinutes,
				"siteName", settings.getString(SettingKey.GENERAL_SITE_NAME)));
	}

	@Async
	public void sendPasswordResetCode(String to, String code, int ttlMinutes) {
		send(TEMPLATE_CODE, to, "密码重置验证码", Map.of("code", code, "ttlMinutes", ttlMinutes,
				"siteName", settings.getString(SettingKey.GENERAL_SITE_NAME)));
	}

	@Async
	public void sendNewDeviceLogin(User user, String ip, String userAgent) {
		if (!dynamicSender.isEnabled()) {
			return;
		}
		send(TEMPLATE_NEW_DEVICE, user.getEmail(), "新设备登录提醒",
				Map.of("ip", ip, "userAgent", userAgent, "time", java.time.LocalDateTime.now().toString(),
						"siteName", settings.getString(SettingKey.GENERAL_SITE_NAME)));
	}

	@Async
	public void sendTestMail(String to) {
		send(TEMPLATE_CODE, to, "SMTP 配置测试", Map.of("code", "TEST", "ttlMinutes", 0, "siteName",
				settings.getString(SettingKey.GENERAL_SITE_NAME)));
	}

	private void send(String template, String to, String subject, Map<String, Object> variables) {
		if (!dynamicSender.isEnabled()) {
			log.info("邮件功能未启用，跳过发送：{} -> {}", subject, to);
			return;
		}
		try {
			Context context = new Context();
			variables.forEach(context::setVariable);
			String html = templateEngine.process(template, context);
			MimeMessage message = dynamicSender.sender().createMimeMessage();
			MimeMessageHelper helper = new MimeMessageHelper(message, false, "UTF-8");
			helper.setFrom(dynamicSender.from());
			helper.setTo(to);
			helper.setSubject(subject);
			helper.setText(html, true);
			dynamicSender.sender().send(message);
		}
		catch (Exception ex) {
			log.error("邮件发送失败：{} -> {}", subject, to, ex);
		}
	}

}
