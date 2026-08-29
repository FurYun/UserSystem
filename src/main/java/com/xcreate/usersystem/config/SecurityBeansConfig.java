package com.xcreate.usersystem.config;

import java.util.HashMap;
import java.util.Map;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import tools.jackson.databind.json.JsonMapper;

import com.xcreate.usersystem.auth.login.LockoutAwareAuthenticationProvider;
import com.xcreate.usersystem.auth.login.LoginAttemptService;
import com.xcreate.usersystem.keys.SigningKeyService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.UserPrincipal;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

/**
 * Spring Authorization Server 与安全相关的基础 Bean。
 * OAuth2 授权/令牌/同意记录全部复用 SAS 官方 JDBC 实现；
 * 应用（client）仓库由 MetaAwareRegisteredClientRepository（@Component）提供，叠加启停控制。
 */
@Configuration
public class SecurityBeansConfig {

	@Bean
	public PasswordEncoder passwordEncoder() {
		Map<String, PasswordEncoder> encoders = new HashMap<>();
		// Argon2id（OWASP 推荐）为新密码默认算法；保留 bcrypt 用于历史数据验证
		encoders.put("argon2", Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8());
		encoders.put("bcrypt", new BCryptPasswordEncoder());
		DelegatingPasswordEncoder encoder = new DelegatingPasswordEncoder("argon2", encoders);
		encoder.setDefaultPasswordEncoderForMatches(Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8());
		return encoder;
	}

	@Bean
	public AuthenticationManager authenticationManager(UserDetailsService userDetailsService,
			PasswordEncoder passwordEncoder, LoginAttemptService loginAttemptService) {
		DaoAuthenticationProvider delegate = new DaoAuthenticationProvider(userDetailsService);
		delegate.setPasswordEncoder(passwordEncoder);
		return new ProviderManager(new LockoutAwareAuthenticationProvider(delegate, loginAttemptService));
	}

	@Bean
	public JdbcOAuth2AuthorizationService authorizationService(JdbcOperations jdbcOperations,
			RegisteredClientRepository registeredClientRepository) {
		JdbcOAuth2AuthorizationService service = new JdbcOAuth2AuthorizationService(jdbcOperations,
				registeredClientRepository);
		// 授权记录的 attributes 中含 Principal（UserPrincipal），
		// 需在 SAS Jackson 序列化的多态允许列表中放行本项目类型
		ClassLoader classLoader = JdbcOAuth2AuthorizationService.class.getClassLoader();
		BasicPolymorphicTypeValidator.Builder validator = BasicPolymorphicTypeValidator.builder()
			.allowIfSubType(UserPrincipal.class);
		JsonMapper jsonMapper = JsonMapper.builder()
			.addModules(SecurityJacksonModules.getModules(classLoader, validator))
			.addModule(new com.xcreate.usersystem.user.UserPrincipalJacksonModule())
			.build();
		service.setAuthorizationRowMapper(
				new JdbcOAuth2AuthorizationService.JsonMapperOAuth2AuthorizationRowMapper(registeredClientRepository,
						jsonMapper));
		service.setAuthorizationParametersMapper(
				new JdbcOAuth2AuthorizationService.JsonMapperOAuth2AuthorizationParametersMapper(jsonMapper));
		return service;
	}

	@Bean
	public JdbcOAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations jdbcOperations,
			RegisteredClientRepository registeredClientRepository) {
		return new JdbcOAuth2AuthorizationConsentService(jdbcOperations, registeredClientRepository);
	}

	@Bean
	public AuthorizationServerSettings authorizationServerSettings(UsersystemProperties properties) {
		AuthorizationServerSettings.Builder builder = AuthorizationServerSettings.builder();
		if (properties.hasIssuer()) {
			builder.issuer(properties.issuer());
		}
		return builder.build();
	}

	/** 令牌声明定制：把用户中心上下文（uid、用户名、角色等）注入 access/id token。 */
	@Bean
	public OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer() {
		return context -> {
			if (context.getPrincipal() instanceof com.xcreate.usersystem.user.UserPrincipal principal) {
				context.getClaims().claim("uid", String.valueOf(principal.getId()));
				context.getClaims().claim("username", principal.getUsername());
				context.getClaims().claim("roles",
						principal.getAuthorities().stream().map(a -> a.getAuthority()).toList());
				if (context.getAuthorizedScopes().contains("profile") && principal.getDisplayName() != null) {
					context.getClaims().claim("name", principal.getDisplayName());
				}
				if (context.getAuthorizedScopes().contains("email")) {
					context.getClaims().claim("email_verified", principal.isEmailVerified());
				}
			}
		};
	}

	/** UserInfo 端点校验 access token 所需的 JwtDecoder，复用数据库中的签名密钥。 */
	@Bean
	public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
		return NimbusJwtDecoder.withJwkSource(jwkSource).build();
	}

	@Bean
	public JWKSource<SecurityContext> jwkSource(SigningKeyService signingKeyService) {
		return signingKeyService.jwkSource();
	}

	/** CORS：来源列表来自数据库配置，热更新生效。 */
	@Bean
	public org.springframework.web.cors.CorsConfigurationSource corsConfigurationSource(SettingsService settings) {
		return request -> {
			var config = new org.springframework.web.cors.CorsConfiguration();
			String origins = settings.getString(SettingKey.GENERAL_CORS_ORIGINS);
			if (!origins.isBlank()) {
				config.setAllowedOrigins(java.util.Arrays.stream(origins.split(",")).map(String::trim)
					.filter(s -> !s.isEmpty()).toList());
			}
			else {
				config.setAllowedOriginPatterns(java.util.List.of());
			}
			config.setAllowedMethods(java.util.List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
			config.setAllowedHeaders(java.util.List.of("Content-Type", "X-XSRF-TOKEN",
					com.xcreate.usersystem.common.idempotency.IdempotencyFilter.HEADER));
			config.setAllowCredentials(true);
			config.setMaxAge(3600L);
			return config;
		};
	}

}
