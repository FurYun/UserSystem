package com.xcreate.usersystem.user;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 复刻 SAS JDBC 存储的序列化环境（多态默认类型 + 允许列表 + 专用模块），
 * 验证 UserPrincipal 能正确写读。
 */
class UserPrincipalJacksonModuleTest {

	private final JsonMapper mapper = JsonMapper.builder()
		.addModules(SecurityJacksonModules.getModules(getClass().getClassLoader(),
				BasicPolymorphicTypeValidator.builder().allowIfSubType(UserPrincipal.class)))
		.addModule(new UserPrincipalJacksonModule())
		.build();

	@Test
	void principalRoundtrip() {
		UserPrincipal original = UserPrincipal.restore(1L, "alice", "{argon2}hash", true, true, true, true,
				false, "Alice", "https://avatar",
				Set.of(new SimpleGrantedAuthority("ROLE_USER"), new SimpleGrantedAuthority("ROLE_ADMIN")),
				Map.of("k", "v"));
		String json = mapper.writeValueAsString(original);
		Object value = mapper.readValue(json, Object.class);
		assertThat(value).isInstanceOf(UserPrincipal.class);
		UserPrincipal restored = (UserPrincipal) value;
		assertThat(restored.getId()).isEqualTo(1L);
		assertThat(restored.getUsername()).isEqualTo("alice");
		assertThat(restored.isTotpEnabled()).isTrue();
		assertThat(restored.isEmailVerified()).isTrue();
		assertThat(restored.getDisplayName()).isEqualTo("Alice");
		assertThat(restored.getAuthorities())
			.extracting(Object::toString)
			.containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
		assertThat(restored.getAttributes()).containsEntry("k", "v");
	}

	@Test
	void principalWithNullOptionalsRoundtrip() {
		UserPrincipal original = UserPrincipal.restore(null, "bob", null, true, true, false, false, false,
				null, null, List.of(new SimpleGrantedAuthority("ROLE_USER")), null);
		String json = mapper.writeValueAsString(original);
		UserPrincipal restored = (UserPrincipal) mapper.readValue(json, Object.class);
		assertThat(restored.getUsername()).isEqualTo("bob");
		assertThat(restored.getId()).isNull();
		assertThat(restored.getAttributes()).isNull();
	}

}
