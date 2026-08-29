package com.xcreate.usersystem.user;

import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PasswordPolicyTest {

	private SettingsService settingsWith(int minLength, boolean mixedCase, boolean digit, boolean special) {
		SettingsService settings = mock(SettingsService.class);
		lenient().when(settings.getInt(any(SettingKey.class))).thenReturn(minLength);
		lenient().when(settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_MIXED_CASE)).thenReturn(mixedCase);
		lenient().when(settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_DIGIT)).thenReturn(digit);
		lenient().when(settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_SPECIAL)).thenReturn(special);
		lenient().when(settings.getInt(SettingKey.SECURITY_PASSWORD_MIN_LENGTH)).thenReturn(minLength);
		lenient().when(settings.getBool(any(SettingKey.class))).thenReturn(false);
		lenient().when(settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_MIXED_CASE)).thenReturn(mixedCase);
		lenient().when(settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_DIGIT)).thenReturn(digit);
		lenient().when(settings.getBool(SettingKey.SECURITY_PASSWORD_REQUIRE_SPECIAL)).thenReturn(special);
		return settings;
	}

	@Test
	void acceptsCompliantPassword() {
		PasswordPolicy policy = new PasswordPolicy(settingsWith(8, true, true, false));
		assertThatCode(() -> policy.validate("alice", "Passw0rd!")).doesNotThrowAnyException();
	}

	@Test
	void rejectsShortPassword() {
		PasswordPolicy policy = new PasswordPolicy(settingsWith(8, false, false, false));
		assertThatThrownBy(() -> policy.validate("alice", "Ab1"))
			.isInstanceOf(ApiException.class)
			.hasMessageContaining("长度至少 8 位");
	}

	@Test
	void rejectsMissingClasses() {
		PasswordPolicy policy = new PasswordPolicy(settingsWith(8, true, true, true));
		assertThatThrownBy(() -> policy.validate("alice", "abcdefgh"))
			.isInstanceOf(ApiException.class)
			.hasMessageContaining("大小写")
			.hasMessageContaining("数字")
			.hasMessageContaining("特殊字符");
	}

	@Test
	void nullPasswordRejected() {
		PasswordPolicy policy = new PasswordPolicy(settingsWith(8, false, false, false));
		assertThatThrownBy(() -> policy.validate("alice", null)).isInstanceOf(ApiException.class);
	}

}
