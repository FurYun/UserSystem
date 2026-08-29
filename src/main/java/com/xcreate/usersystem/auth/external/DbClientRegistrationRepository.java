package com.xcreate.usersystem.auth.external;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.stereotype.Component;

/**
 * 数据库版第三方登录注册仓库：GitHub/Google 凭据存于 system_settings（敏感项加密），
 * 管理端修改后即生效，无需重启。未启用的 Provider 不返回注册信息。
 */
@Component
public class DbClientRegistrationRepository implements ClientRegistrationRepository {

	private final SettingsService settings;

	private final Map<String, CachedRegistration> cache = new ConcurrentHashMap<>();

	public DbClientRegistrationRepository(SettingsService settings) {
		this.settings = settings;
	}

	@Override
	public ClientRegistration findByRegistrationId(String registrationId) {
		return switch (registrationId) {
			case "github" -> resolve("github", SettingKey.OAUTH2_GITHUB_ENABLED, SettingKey.OAUTH2_GITHUB_CLIENT_ID,
					SettingKey.OAUTH2_GITHUB_CLIENT_SECRET, this::github);
			case "google" -> resolve("google", SettingKey.OAUTH2_GOOGLE_ENABLED, SettingKey.OAUTH2_GOOGLE_CLIENT_ID,
					SettingKey.OAUTH2_GOOGLE_CLIENT_SECRET, this::google);
			default -> null;
		};
	}

	/** 登录页展示用：当前已启用且配置完整的 Provider。 */
	public boolean isEnabled(String registrationId) {
		return findByRegistrationId(registrationId) != null;
	}

	private ClientRegistration resolve(String id, SettingKey enabledKey, SettingKey clientIdKey,
			SettingKey secretKey, RegistrationFactory factory) {
		if (!settings.getBool(enabledKey)) {
			return null;
		}
		String clientId = settings.getString(clientIdKey).trim();
		String clientSecret = settings.getString(secretKey).trim();
		if (clientId.isBlank() || clientSecret.isBlank()) {
			return null;
		}
		String fingerprint = clientId + ":" + clientSecret;
		CachedRegistration cached = cache.get(id);
		if (cached != null && cached.fingerprint.equals(fingerprint)) {
			return cached.registration;
		}
		ClientRegistration registration = factory.create(clientId, clientSecret);
		cache.put(id, new CachedRegistration(fingerprint, registration));
		return registration;
	}

	private ClientRegistration github(String clientId, String clientSecret) {
		return ClientRegistration.withRegistrationId("github")
			.clientId(clientId)
			.clientSecret(clientSecret)
			.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
			.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
			.redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
			.scope("read:user", "user:email")
			.authorizationUri("https://github.com/login/oauth/authorize")
			.tokenUri("https://github.com/login/oauth/access_token")
			.userInfoUri("https://api.github.com/user")
			.userNameAttributeName("id")
			.clientName("GitHub")
			.build();
	}

	private ClientRegistration google(String clientId, String clientSecret) {
		return ClientRegistration.withRegistrationId("google")
			.clientId(clientId)
			.clientSecret(clientSecret)
			.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
			.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
			.redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
			.scope("openid", "profile", "email")
			.authorizationUri("https://accounts.google.com/o/oauth2/v2/auth")
			.tokenUri("https://oauth2.googleapis.com/token")
			.userInfoUri("https://openidconnect.googleapis.com/v1/userinfo")
			.jwkSetUri("https://www.googleapis.com/oauth2/v3/certs")
			.issuerUri("https://accounts.google.com")
			.userNameAttributeName("sub")
			.clientName("Google")
			.build();
	}

	@FunctionalInterface
	private interface RegistrationFactory {

		ClientRegistration create(String clientId, String clientSecret);

	}

	private record CachedRegistration(String fingerprint, ClientRegistration registration) {

	}

}
