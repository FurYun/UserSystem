package com.xcreate.usersystem.config;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import com.xcreate.usersystem.common.crypto.AesGcm;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

@Configuration
public class CryptoConfig {

	private static final Logger log = LoggerFactory.getLogger(CryptoConfig.class);

	/**
	 * 生产环境必须提供 APP_MASTER_KEY；本地 dev 允许缺省，此时生成临时密钥（重启后已加密数据不可读）。
	 */
	@Bean
	public AesGcm aesGcm(UsersystemProperties properties, Environment environment) {
		if (properties.hasMasterKey()) {
			return AesGcm.fromBase64Key(properties.masterKey());
		}
		if (environment.matchesProfiles("dev")) {
			byte[] ephemeral = new byte[32];
			new SecureRandom().nextBytes(ephemeral);
			log.warn("未配置 APP_MASTER_KEY，dev 模式使用临时加密密钥：重启后已加密的敏感配置将无法读取");
			return new AesGcm(ephemeral);
		}
		throw new IllegalStateException(
				"缺少 APP_MASTER_KEY：请提供 Base64 编码的 32 字节 AES-256 主密钥（可用 openssl rand -base64 32 生成），用于加密落库的敏感配置");
	}

}
