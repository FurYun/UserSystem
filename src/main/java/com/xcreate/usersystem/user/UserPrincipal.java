package com.xcreate.usersystem.user;

import java.util.Collection;
import java.util.Map;

import org.springframework.security.core.CredentialsContainer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.core.user.OAuth2User;

/**
 * 统一认证主体：同时满足表单登录（UserDetails）与第三方登录（OAuth2User）所需接口。
 */
public class UserPrincipal implements UserDetails, OAuth2User, CredentialsContainer {

	private final Long id;

	private final String username;

	private final String password;

	private final boolean enabled;

	private final boolean accountNonLocked;

	private final boolean emailVerified;

	private final boolean totpEnabled;

	private final boolean mustChangePassword;

	private final String displayName;

	private final String avatarUrl;

	private final Collection<? extends GrantedAuthority> authorities;

	private Map<String, Object> attributes;

	private UserPrincipal(Long id, String username, String password, boolean enabled, boolean accountNonLocked,
			boolean emailVerified, boolean totpEnabled, boolean mustChangePassword, String displayName,
			String avatarUrl, Collection<? extends GrantedAuthority> authorities) {
		this.id = id;
		this.username = username;
		this.password = password;
		this.enabled = enabled;
		this.accountNonLocked = accountNonLocked;
		this.emailVerified = emailVerified;
		this.totpEnabled = totpEnabled;
		this.mustChangePassword = mustChangePassword;
		this.displayName = displayName;
		this.avatarUrl = avatarUrl;
		this.authorities = authorities;
	}

	public static UserPrincipal from(User user, Collection<? extends GrantedAuthority> authorities) {
		return new UserPrincipal(user.getId(), user.getUsername(), user.getPasswordHash(),
				user.getStatus() != UserStatus.DISABLED, user.getStatus() != UserStatus.LOCKED,
				user.isEmailVerified(), user.isTotpEnabled(), user.isMustChangePassword(), user.getDisplayName(),
				user.getAvatarUrl(), authorities);
	}

	/** 供 SAS 授权记录反序列化恢复使用（不回查数据库）。 */
	public static UserPrincipal restore(Long id, String username, String password, boolean enabled,
			boolean accountNonLocked, boolean emailVerified, boolean totpEnabled, boolean mustChangePassword,
			String displayName, String avatarUrl, Collection<? extends GrantedAuthority> authorities,
			Map<String, Object> attributes) {
		UserPrincipal principal = new UserPrincipal(id, username, password, enabled, accountNonLocked, emailVerified,
				totpEnabled, mustChangePassword, displayName, avatarUrl, authorities);
		principal.attributes = attributes;
		return principal;
	}

	public static UserPrincipal from(User user, Collection<? extends GrantedAuthority> authorities,
			Map<String, Object> attributes) {
		UserPrincipal principal = from(user, authorities);
		principal.attributes = attributes;
		return principal;
	}

	public static UserPrincipal passwordless(String username, Collection<? extends GrantedAuthority> authorities,
			Long id) {
		return new UserPrincipal(id, username, null, true, true, true, false, false, null, null, authorities);
	}

	@Override
	public Collection<? extends GrantedAuthority> getAuthorities() {
		return authorities;
	}

	@Override
	public String getPassword() {
		return password;
	}

	@Override
	public String getUsername() {
		return username;
	}

	@Override
	public boolean isAccountNonExpired() {
		return true;
	}

	@Override
	public boolean isAccountNonLocked() {
		return accountNonLocked;
	}

	@Override
	public boolean isCredentialsNonExpired() {
		return true;
	}

	@Override
	public boolean isEnabled() {
		return enabled;
	}

	@Override
	public Map<String, Object> getAttributes() {
		return attributes;
	}

	@Override
	public String getName() {
		return username;
	}

	@Override
	public void eraseCredentials() {
		// password 为 final 字段；UserPrincipal 不携带明文密码之外的凭据
	}

	public Long getId() {
		return id;
	}

	public boolean isEmailVerified() {
		return emailVerified;
	}

	public boolean isTotpEnabled() {
		return totpEnabled;
	}

	public boolean isMustChangePassword() {
		return mustChangePassword;
	}

	public String getDisplayName() {
		return displayName;
	}

	public String getAvatarUrl() {
		return avatarUrl;
	}

}
