package com.xcreate.usersystem.client;

import com.xcreate.usersystem.common.exception.ApiException;

import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;

/**
 * RegisteredClientRepository 包装：在官方 JDBC 实现之上叠加管理元数据（enabled 开关）。
 * 已停用的应用对所有 OAuth 客户端认证不可见（等于拒绝其发起任何新授权/刷新）。
 */
@Component
public class MetaAwareRegisteredClientRepository implements RegisteredClientRepository {

	private final JdbcRegisteredClientRepository delegate;

	private final ClientMetaRepository metaRepository;

	public MetaAwareRegisteredClientRepository(JdbcOperations jdbcOperations, ClientMetaRepository metaRepository) {
		this.delegate = new JdbcRegisteredClientRepository(jdbcOperations);
		this.metaRepository = metaRepository;
	}

	@Override
	public void save(RegisteredClient registeredClient) {
		delegate.save(registeredClient);
	}

	@Override
	public RegisteredClient findById(String id) {
		return delegate.findById(id);
	}

	@Override
	public RegisteredClient findByClientId(String clientId) {
		RegisteredClient client = delegate.findByClientId(clientId);
		if (client == null) {
			return null;
		}
		return metaRepository.findById(clientId).filter(meta -> !meta.isEnabled()).isPresent() ? null : client;
	}

	public void requireEnabled(String clientId) {
		RegisteredClient client = delegate.findByClientId(clientId);
		if (client == null) {
			throw ApiException.notFound("应用不存在");
		}
		if (metaRepository.findById(clientId).map(meta -> !meta.isEnabled()).orElse(false)) {
			throw ApiException.conflict("应用已停用");
		}
	}

	public RegisteredClient findRequiredByClientId(String clientId) {
		RegisteredClient client = delegate.findByClientId(clientId);
		if (client == null) {
			throw ApiException.notFound("应用不存在");
		}
		return client;
	}

}
