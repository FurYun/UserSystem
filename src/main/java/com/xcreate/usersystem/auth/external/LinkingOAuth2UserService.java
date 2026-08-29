package com.xcreate.usersystem.auth.external;

import java.security.SecureRandom;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.Role;
import com.xcreate.usersystem.user.RoleRepository;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;
import com.xcreate.usersystem.user.UserAuthorities;
import com.xcreate.usersystem.user.UserRepository;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 第三方登录账号联动：
 * <ul>
 * <li>已绑定身份 → 直接登录</li>
 * <li>未绑定 + 邮箱匹配已验证用户 → 自动绑定并登录</li>
 * <li>当前已登录（绑定模式）→ 绑定到当前账号</li>
 * <li>其余情况（注册开关开启）→ 创建新账号并绑定</li>
 * </ul>
 */
@Service
public class LinkingOAuth2UserService extends DefaultOAuth2UserService {

	private static final SecureRandom RANDOM = new SecureRandom();

	private final ExternalIdentityRepository identityRepository;

	private final UserRepository userRepository;

	private final RoleRepository roleRepository;

	private final UserAuthorities userAuthorities;

	private final SettingsService settings;

	private final PasswordEncoder passwordEncoder;

	private final AuditService audit;

	public LinkingOAuth2UserService(ExternalIdentityRepository identityRepository, UserRepository userRepository,
			RoleRepository roleRepository, UserAuthorities userAuthorities, SettingsService settings,
			PasswordEncoder passwordEncoder, AuditService audit) {
		this.identityRepository = identityRepository;
		this.userRepository = userRepository;
		this.roleRepository = roleRepository;
		this.userAuthorities = userAuthorities;
		this.settings = settings;
		this.passwordEncoder = passwordEncoder;
		this.audit = audit;
	}

	@Override
	@Transactional
	public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
		OAuth2User oauth2User = super.loadUser(userRequest);
		String provider = userRequest.getClientRegistration().getRegistrationId();
		String providerUserId = String.valueOf(oauth2User.getName());
		Map<String, Object> attributes = oauth2User.getAttributes();

		Authentication current = SecurityContextHolder.getContext().getAuthentication();
		if (current != null && current.isAuthenticated() && current.getPrincipal() instanceof UserPrincipal loggedIn
				&& !"anonymousUser".equals(current.getName())) {
			return bindToCurrentUser(provider, providerUserId, attributes, loggedIn);
		}

		ExternalIdentity identity = identityRepository.findByProviderAndProviderUserId(provider, providerUserId)
			.orElse(null);
		if (identity != null) {
			User user = identity.getUser();
			requireActive(user);
			audit.record(AuditEvent.LOGIN_SUCCESS, user, Map.of("via", provider), null);
			return UserPrincipal.from(user, userAuthorities.of(user), attributes);
		}

		String email = stringValue(attributes.get("email"));
		boolean emailVerified = Boolean.parseBoolean(String.valueOf(attributes.getOrDefault("email_verified",
				attributes.getOrDefault("emailVerified", Boolean.FALSE))));

		if (email != null && emailVerified) {
			User existing = userRepository.findByEmailIgnoreCase(email).orElse(null);
			if (existing != null) {
				requireActive(existing);
				bind(existing, provider, providerUserId);
				audit.record(AuditEvent.IDENTITY_BOUND, existing, Map.of("provider", provider, "auto",
						emailMatched(existing)), null);
				audit.record(AuditEvent.LOGIN_SUCCESS, existing, Map.of("via", provider), null);
				return UserPrincipal.from(existing, userAuthorities.of(existing), attributes);
			}
		}

		if (!settings.getBool(SettingKey.GENERAL_REGISTRATION_ENABLED)) {
			throw new OAuth2AuthenticationException(new OAuth2Error("registration_closed"), "站点已关闭自助注册");
		}

		User created = createUser(provider, providerUserId, attributes, email, emailVerified);
		bind(created, provider, providerUserId);
		audit.record(AuditEvent.USER_CREATED, created, Map.of("via", provider), null);
		audit.record(AuditEvent.IDENTITY_BOUND, created, Map.of("provider", provider), null);
		audit.record(AuditEvent.LOGIN_SUCCESS, created, Map.of("via", provider), null);
		return UserPrincipal.from(created, userAuthorities.of(created), attributes);
	}

	private OAuth2User bindToCurrentUser(String provider, String providerUserId, Map<String, Object> attributes,
			UserPrincipal loggedIn) {
		User user = userRepository.findById(loggedIn.getId()).orElseThrow();
		identityRepository.findByProviderAndProviderUserId(provider, providerUserId).ifPresent(existing -> {
			if (!existing.getUser().getId().equals(user.getId())) {
				throw new OAuth2AuthenticationException(new OAuth2Error("already_bound"), "该第三方账号已绑定其他用户");
			}
		});
		if (identityRepository.findByProviderAndProviderUserId(provider, providerUserId).isEmpty()) {
			bind(user, provider, providerUserId);
			audit.record(AuditEvent.IDENTITY_BOUND, user, Map.of("provider", provider), null);
		}
		return UserPrincipal.from(user, userAuthorities.of(user), attributes);
	}

	private void bind(User user, String provider, String providerUserId) {
		ExternalIdentity identity = new ExternalIdentity();
		identity.setUser(user);
		identity.setProvider(provider);
		identity.setProviderUserId(providerUserId);
		identityRepository.save(identity);
	}

	private User createUser(String provider, String providerUserId, Map<String, Object> attributes, String email,
			boolean emailVerified) {
		User user = new User();
		user.setUsername(generateUsername(provider, attributes));
		if (email != null) {
			user.setEmail(email.toLowerCase(Locale.ROOT));
			user.setEmailVerified(emailVerified);
		}
		// 第三方登录用户不使用密码登录：写入不可预测的随机密码哈希占位
		user.setPasswordHash(passwordEncoder.encode(randomSecret()));
		user.setDisplayName(stringValue(attributes.get("name")));
		user.setAvatarUrl(stringValue(attributes.get("avatar_url")) == null
				? stringValue(attributes.get("picture")) : stringValue(attributes.get("avatar_url")));
		Role userRole = roleRepository.findByCode(Role.USER).orElseThrow();
		user.getRoles().add(userRole);
		return userRepository.save(user);
	}

	private String generateUsername(String provider, Map<String, Object> attributes) {
		String base = stringValue(attributes.get("login"));
		if (base == null) {
			base = stringValue(attributes.get("name"));
		}
		if (base == null) {
			base = "user" + java.util.UUID.randomUUID().toString().substring(0, 8);
		}
		String prefix = provider.substring(0, 1).toUpperCase(Locale.ROOT) + provider.substring(1) + "_";
		String candidate = sanitize(base);
		while (userRepository.existsByUsernameIgnoreCase(candidate)) {
			candidate = sanitize(base) + "_" + Integer.toString(RANDOM.nextInt(10000));
		}
		return prefix + candidate;
	}

	private String sanitize(String raw) {
		String cleaned = raw.replaceAll("[^A-Za-z0-9_.-]", "_");
		return cleaned.isBlank() ? "user" : cleaned.substring(0, Math.min(60, cleaned.length()));
	}

	private String emailMatched(User user) {
		return String.valueOf(user.isEmailVerified());
	}

	private void requireActive(User user) {
		switch (user.getStatus()) {
			case DISABLED -> throw new OAuth2AuthenticationException(new OAuth2Error("disabled"), "账号已被禁用");
			case LOCKED -> throw new OAuth2AuthenticationException(new OAuth2Error("locked"), "账号已被锁定");
			default -> {
			}
		}
	}

	private static String stringValue(Object value) {
		return value == null ? null : String.valueOf(value);
	}

	private static String randomSecret() {
		byte[] bytes = new byte[32];
		RANDOM.nextBytes(bytes);
		return java.util.HexFormat.of().formatHex(bytes);
	}

}
