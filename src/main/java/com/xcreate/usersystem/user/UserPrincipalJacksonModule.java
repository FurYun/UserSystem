package com.xcreate.usersystem.user;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.module.SimpleModule;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * UserPrincipal 的 Jackson3 反序列化支持：SAS 的 JDBC 授权记录以多态 JSON 存取
 * Principal，需要允许列表 + 专用反序列化器（UserPrincipal 字段全部 final）。
 */
public class UserPrincipalJacksonModule extends SimpleModule {

	public UserPrincipalJacksonModule() {
		super("UserPrincipalModule");
		addDeserializer(UserPrincipal.class, new Deserializer());
	}

	private static final class Deserializer extends ValueDeserializer<UserPrincipal> {

		@Override
		public UserPrincipal deserialize(JsonParser parser, DeserializationContext context) {
			JsonNode node = parser.readValueAsTree();
			List<GrantedAuthority> authorities = new ArrayList<>();
			JsonNode authoritiesNode = unwrap(node.get("authorities"));
			if (authoritiesNode != null && authoritiesNode.isArray()) {
				authoritiesNode.forEach(a -> {
					JsonNode authority = a.get("authority");
					if (authority != null) {
						authorities.add(new SimpleGrantedAuthority(authority.asString()));
					}
				});
			}
			Map<String, Object> attributes = null;
			JsonNode attributesNode = unwrap(node.get("attributes"));
			if (attributesNode != null && attributesNode.isObject()) {
				Map<String, Object> collected = new LinkedHashMap<>();
				attributesNode.properties().forEach(e -> collected.put(e.getKey(), scalarOrRaw(e.getValue())));
				// @class 是多态类型元数据，不是真实属性
				collected.remove("@class");
				attributes = collected.isEmpty() ? null : collected;
			}
			return UserPrincipal.restore(
					node.hasNonNull("id") ? node.get("id").asLong() : null,
					textOrNull(node, "username"),
					textOrNull(node, "password"),
					node.path("enabled").asBoolean(true),
					node.path("accountNonLocked").asBoolean(true),
					node.path("emailVerified").asBoolean(false),
					node.path("totpEnabled").asBoolean(false),
					node.path("mustChangePassword").asBoolean(false),
					textOrNull(node, "displayName"),
					textOrNull(node, "avatarUrl"),
					authorities,
					attributes);
		}

		/** Jackson 默认类型包装：集合序列化为 [typeId, 实际值] 数组，先解包。 */
		private static JsonNode unwrap(JsonNode node) {
			if (node != null && node.isArray() && node.size() == 2 && node.get(0).isString()
					&& node.get(0).asString().contains("$")) {
				return node.get(1);
			}
			return node;
		}

		private static Object scalarOrRaw(JsonNode node) {
			if (node == null || node.isNull()) {
				return null;
			}
			return node.isValueNode() ? node.asString() : node.toString();
		}

		private static String textOrNull(JsonNode node, String field) {
			return node.hasNonNull(field) ? node.get(field).asString() : null;
		}

	}

}
