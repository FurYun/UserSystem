package com.xcreate.usersystem.session;

import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Component;

/** 按用户名吊销全部登录会话（禁用/锁定/删除用户、重置密码时使用）。 */
@Component
public class SessionRevoker {

	private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;

	public SessionRevoker(FindByIndexNameSessionRepository<? extends Session> sessionRepository) {
		this.sessionRepository = sessionRepository;
	}

	public void revokeAllByUsername(String username) {
		if (username == null) {
			return;
		}
		sessionRepository
			.findByIndexNameAndIndexValue(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME, username)
			.keySet()
			.forEach(sessionRepository::deleteById);
	}

}
