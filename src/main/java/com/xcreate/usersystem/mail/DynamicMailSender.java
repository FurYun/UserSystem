package com.xcreate.usersystem.mail;

import java.util.Properties;

import com.xcreate.usersystem.common.crypto.AesGcm;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.stereotype.Component;

/**
 * 依据 system_settings 动态构建 JavaMailSender：SMTP 配置在管理端修改后无需重启。
 */
@Component
public class DynamicMailSender {

	private final SettingsService settings;

	private final AesGcm aesGcm;

	private volatile CachedSender cached;

	public DynamicMailSender(SettingsService settings, AesGcm aesGcm) {
		this.settings = settings;
		this.aesGcm = aesGcm;
	}

	public boolean isEnabled() {
		return settings.getBool(SettingKey.MAIL_ENABLED) && !settings.getString(SettingKey.MAIL_HOST).isBlank();
	}

	/** 按当前配置构建发送器（配置变化时重建）。 */
	public JavaMailSender sender() {
		String fingerprint = settings.getString(SettingKey.MAIL_HOST) + ":" + settings.getInt(SettingKey.MAIL_PORT)
				+ ":" + settings.getString(SettingKey.MAIL_USERNAME) + ":" + settings.getBool(SettingKey.MAIL_SSL)
				+ ":" + settings.getBool(SettingKey.MAIL_STARTTLS) + ":"
				+ settings.getString(SettingKey.MAIL_PASSWORD).hashCode();
		CachedSender current = cached;
		if (current != null && current.fingerprint.equals(fingerprint)) {
			return current.sender;
		}
		synchronized (this) {
			if (cached != null && cached.fingerprint.equals(fingerprint)) {
				return cached.sender;
			}
			JavaMailSenderImpl impl = new JavaMailSenderImpl();
			impl.setHost(settings.getString(SettingKey.MAIL_HOST).trim());
			impl.setPort(settings.getInt(SettingKey.MAIL_PORT));
			impl.setUsername(settings.getString(SettingKey.MAIL_USERNAME).trim());
			String password = settings.getString(SettingKey.MAIL_PASSWORD);
			if (!password.isBlank()) {
				impl.setPassword(password);
			}
			Properties props = impl.getJavaMailProperties();
			props.put("mail.smtp.auth", "true");
			props.put("mail.smtp.starttls.enable", String.valueOf(settings.getBool(SettingKey.MAIL_STARTTLS)));
			props.put("mail.smtp.ssl.enable", String.valueOf(settings.getBool(SettingKey.MAIL_SSL)));
			cached = new CachedSender(fingerprint, impl);
			return impl;
		}
	}

	public String from() {
		return settings.getString(SettingKey.MAIL_FROM).trim();
	}

	private record CachedSender(String fingerprint, JavaMailSender sender) {

	}

}
