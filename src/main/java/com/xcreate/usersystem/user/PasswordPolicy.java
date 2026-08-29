package com.xcreate.usersystem.user;

import java.util.ArrayList;
import java.util.List;

import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.stereotype.Component;

/** 可配置密码策略校验（注册、改密、重置共用）。 */
@Component
public class PasswordPolicy {

	private final SettingsService settings;

	public PasswordPolicy(SettingsService settings) {
		this.settings = settings;
	}

	public void validate(String username, String rawPassword) {
		List<String> violations = new ArrayList<>();
		int minLength = settings.getInt(SettingKey.SECURITY_PASSWORD_MIN_LENGTH);
		if (rawPassword == null || rawPassword.length() < minLength) {
			violations.add("长度至少 " + minLength + " 位");
		}
		if (settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_MIXED_CASE) && rawPassword != null) {
			boolean hasLower = rawPassword.chars().anyMatch(Character::isLowerCase);
			boolean hasUpper = rawPassword.chars().anyMatch(Character::isUpperCase);
			if (!hasLower || !hasUpper) {
				violations.add("需同时包含大小写字母");
			}
		}
		if (settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_DIGIT) && rawPassword != null
				&& rawPassword.chars().noneMatch(Character::isDigit)) {
			violations.add("需包含数字");
		}
		if (settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_SPECIAL) && rawPassword != null
				&& rawPassword.chars().allMatch(Character::isLetterOrDigit)) {
			violations.add("需包含特殊字符");
		}
		if (!violations.isEmpty()) {
			throw ApiException.badRequest("密码不满足策略：" + String.join("；", violations));
		}
	}

}
