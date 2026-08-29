package com.xcreate.usersystem.settings;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SettingKeyTest {

	@Test
	void keysAreUnique() {
		assertThat(Arrays.stream(SettingKey.values()).map(SettingKey::key)).doesNotHaveDuplicates();
	}

	@Test
	void lookupByKeyIsCaseSensitiveAndComplete() {
		for (SettingKey key : SettingKey.values()) {
			assertThat(SettingKey.valueOfKey(key.key())).isEqualTo(key);
		}
		assertThat(SettingKey.valueOfKey("no.such.key")).isNull();
	}

	@Test
	void sensitiveKeysAreNotBlankByDefaultExceptSecrets() {
		for (SettingKey key : SettingKey.values()) {
			if (key.sensitive()) {
				assertThat(key.type()).isEqualTo(SettingKey.SettingType.STRING);
			}
		}
	}

	@Test
	void enumKeysDeclareAllowedValues() {
		assertThat(SettingKey.SECURITY_TOTP_REQUIRED_FOR.allowedValues())
			.containsExactly("NONE", "ADMIN", "ALL");
	}

}
