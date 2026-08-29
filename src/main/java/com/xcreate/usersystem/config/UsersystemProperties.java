package com.xcreate.usersystem.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * 引导级配置（仅保留无法入库的项：发行者、加密主密钥、初始管理员密码）。
 * 其余运行期配置一律走 system_settings 表。
 */
@ConfigurationProperties(prefix = "usersystem")
public record UsersystemProperties(String issuer, String masterKey, String adminInitialPassword) {

	public UsersystemProperties {
		if (issuer == null) {
			issuer = "";
		}
		if (masterKey == null) {
			masterKey = "";
		}
		if (adminInitialPassword == null) {
			adminInitialPassword = "";
		}
	}

	public boolean hasIssuer() {
		return !issuer.isBlank();
	}

	public boolean hasMasterKey() {
		return !masterKey.isBlank();
	}

	public boolean hasAdminInitialPassword() {
		return !adminInitialPassword.isBlank();
	}

}
