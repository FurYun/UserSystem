package com.xcreate.usersystem.client;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/** OAuth 应用（client）管理：SAS RegisteredClient + 管理元数据的组合生命周期。 */
@Service
public class ClientService {

	private static final SecureRandom RANDOM = new SecureRandom();

	private static final String SECRET_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";

	private static final Set<String> ALLOWED_GRANT_TYPES = Set.of("authorization_code", "client_credentials",
			"refresh_token", "device_code");

	private final MetaAwareRegisteredClientRepository repository;

	private final ClientMetaRepository metaRepository;

	private final JdbcOperations jdbcOperations;

	private final PasswordEncoder passwordEncoder;

	private final SettingsService settings;

	private final AuditService audit;

	public ClientService(MetaAwareRegisteredClientRepository repository, ClientMetaRepository metaRepository,
			JdbcOperations jdbcOperations, PasswordEncoder passwordEncoder, SettingsService settings,
			AuditService audit) {
		this.repository = repository;
		this.metaRepository = metaRepository;
		this.jdbcOperations = jdbcOperations;
		this.passwordEncoder = passwordEncoder;
		this.settings = settings;
		this.audit = audit;
	}

	// ---------- 请求/视图 ----------

	public record TokenTtls(Integer accessTokenMinutes, Integer refreshTokenDays, Integer deviceCodeMinutes) {

	}

	public record CreateRequest(@jakarta.validation.constraints.NotBlank String name, String description,
			boolean publicClient, Set<String> grantTypes, List<String> redirectUris,
			List<String> postLogoutRedirectUris, Set<String> scopes, TokenTtls ttls) {

	}

	public record UpdateRequest(String name, String description, Set<String> grantTypes, List<String> redirectUris,
			List<String> postLogoutRedirectUris, Set<String> scopes, TokenTtls ttls) {

	}

	public record ClientView(String id, String clientId, String clientName, String description, boolean enabled,
			boolean publicClient, boolean requireConsent, Set<String> grantTypes, List<String> redirectUris,
			List<String> postLogoutRedirectUris, Set<String> scopes, Integer accessTokenTtlMinutes,
			Integer refreshTokenTtlDays, Integer deviceCodeTtlMinutes, Instant clientIdIssuedAt, Instant createdAt,
			String createdBy) {

	}

	public record CreatedClient(ClientView view, String clientSecret) {

	}

	// ---------- 生命周期 ----------

	@Transactional
	public CreatedClient create(CreateRequest request, String actor) {
		validateRequest(request.grantTypes(), request.redirectUris(), request.scopes());
		String clientId = randomToken(24);
		String secret = request.publicClient() ? null : randomToken(48);
		Instant now = Instant.now();

		TokenSettings tokenSettings = tokenSettings(request.ttls());
		RegisteredClient.Builder builder = RegisteredClient.withId(UUID.randomUUID().toString())
			.clientId(clientId)
			.clientIdIssuedAt(now)
			.clientName(request.name().trim())
			.authorizationGrantTypes(types -> types.addAll(grants(request.grantTypes())))
			.scopes(scopes -> request.scopes().forEach(scopes::add))
			.tokenSettings(tokenSettings)
			.clientSettings(ClientSettings.builder()
				.requireProofKey(request.publicClient())
				.requireAuthorizationConsent(true)
				.build());
		if (request.publicClient()) {
			builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
		}
		else {
			builder.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
				.clientSecret(passwordEncoder.encode(secret));
		}
		if (request.redirectUris() != null) {
			builder.redirectUris(uris -> request.redirectUris().forEach(uris::add));
		}
		if (request.postLogoutRedirectUris() != null) {
			builder.postLogoutRedirectUris(uris -> request.postLogoutRedirectUris().forEach(uris::add));
		}
		RegisteredClient client = builder.build();
		repository.save(client);

		ClientMeta meta = new ClientMeta();
		meta.setClientId(clientId);
		meta.setEnabled(true);
		meta.setDescription(request.description());
		meta.setCreatedBy(actor);
		metaRepository.save(meta);

		audit.record(AuditEvent.CLIENT_CREATED, null, actor, Map.of("clientId", clientId, "name",
				request.name()), null);
		return new CreatedClient(toView(client, meta), secret);
	}

	@Transactional
	public ClientView update(String clientId, UpdateRequest request, String actor) {
		repository.requireEnabled(clientId);
		RegisteredClient existing = repository.findRequiredByClientId(clientId);
		validateRequest(request.grantTypes(), request.redirectUris(), request.scopes());

		RegisteredClient.Builder builder = RegisteredClient.from(existing);
		if (request.name() != null && !request.name().isBlank()) {
			builder.clientName(request.name().trim());
		}
		if (request.grantTypes() != null) {
			builder.authorizationGrantTypes(types -> {
				types.clear();
				types.addAll(grants(request.grantTypes()));
			});
		}
		if (request.redirectUris() != null) {
			builder.redirectUris(uris -> {
				uris.clear();
				request.redirectUris().forEach(uris::add);
			});
		}
		if (request.postLogoutRedirectUris() != null) {
			builder.postLogoutRedirectUris(uris -> {
				uris.clear();
				request.postLogoutRedirectUris().forEach(uris::add);
			});
		}
		if (request.scopes() != null) {
			builder.scopes(scopes -> {
				scopes.clear();
				request.scopes().forEach(scopes::add);
			});
		}
		if (request.ttls() != null) {
			builder.tokenSettings(mergedTokenSettings(existing, request.ttls()));
		}
		RegisteredClient updated = builder.build();
		repository.save(updated);

		ClientMeta meta = metaRepository.findById(clientId).orElseGet(() -> {
			ClientMeta created = new ClientMeta();
			created.setClientId(clientId);
			return created;
		});
		if (request.description() != null) {
			meta.setDescription(request.description());
		}
		meta.setUpdatedAt(Instant.now());
		metaRepository.save(meta);

		audit.record(AuditEvent.CLIENT_UPDATED, null, actor, Map.of("clientId", clientId), null);
		return toView(updated, meta);
	}

	@Transactional
	public void setStatus(String actor, String clientId, boolean enabled) {
		repository.findRequiredByClientId(clientId);
		ClientMeta meta = metaRepository.findById(clientId).orElseGet(() -> {
			ClientMeta created = new ClientMeta();
			created.setClientId(clientId);
			return created;
		});
		meta.setEnabled(enabled);
		meta.setUpdatedAt(Instant.now());
		metaRepository.save(meta);
		audit.record(AuditEvent.CLIENT_STATUS_CHANGED, null, actor,
				Map.of("clientId", clientId, "enabled", enabled), null);
	}

	/** 重置 secret：天生非幂等（每次生成新值），旧 secret 立即失效。 */
	@Transactional
	public String resetSecret(String clientId, String actor) {
		RegisteredClient client = repository.findRequiredByClientId(clientId);
		if (client.getClientSecret() == null) {
			throw ApiException.conflict("公开客户端（PKCE）没有客户端密钥");
		}
		String secret = randomToken(48);
		RegisteredClient updated = RegisteredClient.from(client)
			.clientSecret(passwordEncoder.encode(secret))
			.build();
		repository.save(updated);
		audit.record(AuditEvent.CLIENT_SECRET_RESET, null, actor, Map.of("clientId", clientId), null);
		return secret;
	}

	@Transactional
	public void delete(String clientId, String actor) {
		RegisteredClient client = repository.findRequiredByClientId(clientId);
		jdbcOperations.update("DELETE FROM oauth2_authorization WHERE registered_client_id = ?", client.getId());
		jdbcOperations.update("DELETE FROM oauth2_authorization_consent WHERE registered_client_id = ?",
				client.getId());
		jdbcOperations.update("DELETE FROM oauth2_registered_client WHERE id = ?", client.getId());
		metaRepository.deleteById(clientId);
		audit.record(AuditEvent.CLIENT_DELETED, null, actor, Map.of("clientId", clientId), null);
	}

	public ClientView get(String clientId) {
		RegisteredClient client = repository.findRequiredByClientId(clientId);
		ClientMeta meta = metaRepository.findById(clientId).orElseGet(() -> {
			ClientMeta created = new ClientMeta();
			created.setClientId(clientId);
			created.setEnabled(true);
			return created;
		});
		return toView(client, meta);
	}

	public List<ClientView> list() {
		return jdbcOperations.queryForList("SELECT client_id FROM oauth2_registered_client ORDER BY client_id_issued_at DESC",
				String.class)
			.stream()
			.map(this::get)
			.toList();
	}

	// ---------- 内部 ----------

	private void validateRequest(Set<String> grantTypes, List<String> redirectUris, Set<String> scopes) {
		if (grantTypes == null || grantTypes.isEmpty()) {
			throw ApiException.badRequest("至少选择一种授权类型");
		}
		for (String grantType : grantTypes) {
			if (!ALLOWED_GRANT_TYPES.contains(grantType)) {
				throw ApiException.badRequest("不支持的授权类型：" + grantType);
			}
		}
		boolean authCode = grantTypes.contains("authorization_code") || grantTypes.contains("device_code");
		if (authCode && (redirectUris == null || redirectUris.stream().anyMatch(uri -> !isAbsoluteUri(uri)))) {
			throw ApiException.badRequest("redirect_uris 必须为合法的绝对地址");
		}
		if (scopes != null && scopes.contains("openid") && !grantTypes.contains("authorization_code")
				&& !grantTypes.contains("device_code")) {
			throw ApiException.badRequest("openid scope 仅支持授权码/设备码流程");
		}
	}

	private boolean isAbsoluteUri(String uri) {
		return StringUtils.hasText(uri) && (uri.startsWith("https://") || uri.startsWith("http://")
				|| uri.startsWith("com.example.") || uri.contains("://"));
	}

	private Set<AuthorizationGrantType> grants(Set<String> grantTypes) {
		return grantTypes.stream().map(g -> switch (g) {
			case "authorization_code" -> AuthorizationGrantType.AUTHORIZATION_CODE;
			case "client_credentials" -> AuthorizationGrantType.CLIENT_CREDENTIALS;
			case "refresh_token" -> AuthorizationGrantType.REFRESH_TOKEN;
			case "device_code" -> AuthorizationGrantType.DEVICE_CODE;
			default -> throw ApiException.badRequest("不支持的授权类型：" + g);
		}).collect(java.util.stream.Collectors.toUnmodifiableSet());
	}

	private Set<String> toGrantNames(RegisteredClient client) {
		return client.getAuthorizationGrantTypes()
			.stream()
			.map(AuthorizationGrantType::getValue)
			.collect(java.util.stream.Collectors.toUnmodifiableSet());
	}

	private TokenSettings tokenSettings(TokenTtls ttls) {
		int accessMinutes = ttls != null && ttls.accessTokenMinutes() != null ? ttls.accessTokenMinutes()
				: settings.getInt(SettingKey.TOKEN_ACCESS_TTL_MINUTES);
		int refreshDays = ttls != null && ttls.refreshTokenDays() != null ? ttls.refreshTokenDays()
				: settings.getInt(SettingKey.TOKEN_REFRESH_TTL_DAYS);
		int deviceMinutes = ttls != null && ttls.deviceCodeMinutes() != null ? ttls.deviceCodeMinutes()
				: settings.getInt(SettingKey.TOKEN_DEVICE_CODE_TTL_MINUTES);
		return TokenSettings.builder()
			.reuseRefreshTokens(false)
			.accessTokenTimeToLive(Duration.ofMinutes(Math.max(1, accessMinutes)))
			.refreshTokenTimeToLive(Duration.ofDays(Math.max(1, refreshDays)))
			.deviceCodeTimeToLive(Duration.ofMinutes(Math.max(1, deviceMinutes)))
			.build();
	}

	private TokenSettings mergedTokenSettings(RegisteredClient existing, TokenTtls ttls) {
		Duration access = ttls.accessTokenMinutes() != null ? Duration.ofMinutes(ttls.accessTokenMinutes())
				: existing.getTokenSettings().getAccessTokenTimeToLive();
		Duration refresh = ttls.refreshTokenDays() != null ? Duration.ofDays(ttls.refreshTokenDays())
				: existing.getTokenSettings().getRefreshTokenTimeToLive();
		Duration device = ttls.deviceCodeMinutes() != null ? Duration.ofMinutes(ttls.deviceCodeMinutes())
				: existing.getTokenSettings().getDeviceCodeTimeToLive();
		return TokenSettings.builder()
			.reuseRefreshTokens(existing.getTokenSettings().isReuseRefreshTokens())
			.accessTokenTimeToLive(access)
			.refreshTokenTimeToLive(refresh)
			.deviceCodeTimeToLive(device)
			.build();
	}

	private ClientView toView(RegisteredClient client, ClientMeta meta) {
		boolean publicClient = client.getClientAuthenticationMethods()
			.contains(ClientAuthenticationMethod.NONE);
		return new ClientView(client.getId(), client.getClientId(), client.getClientName(), meta.getDescription(),
				meta.isEnabled(), publicClient, client.getClientSettings().isRequireAuthorizationConsent(),
				toGrantNames(client), List.copyOf(client.getRedirectUris()),
				List.copyOf(client.getPostLogoutRedirectUris()), client.getScopes(),
				(int) client.getTokenSettings().getAccessTokenTimeToLive().toMinutes(),
				(int) client.getTokenSettings().getRefreshTokenTimeToLive().toDays(),
				client.getTokenSettings().getDeviceCodeTimeToLive() == null ? null
						: (int) client.getTokenSettings().getDeviceCodeTimeToLive().toMinutes(),
				client.getClientIdIssuedAt(), meta.getCreatedAt(), meta.getCreatedBy());
	}

	private String randomToken(int length) {
		StringBuilder sb = new StringBuilder(length);
		for (int i = 0; i < length; i++) {
			sb.append(SECRET_ALPHABET.charAt(RANDOM.nextInt(SECRET_ALPHABET.length())));
		}
		return sb.toString();
	}

}
