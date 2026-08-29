package com.xcreate.usersystem.user;

import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;

/** 由用户角色生成 Spring Security 权限集合。 */
@Component
public class UserAuthorities {

	public Set<GrantedAuthority> of(User user) {
		return user.getRoles().stream()
			.map(role -> (GrantedAuthority) new SimpleGrantedAuthority("ROLE_" + role.getCode()))
			.collect(Collectors.toUnmodifiableSet());
	}

	public Set<String> roleCodes(User user) {
		return user.getRoles().stream().map(Role::getCode).collect(Collectors.toUnmodifiableSet());
	}

}
