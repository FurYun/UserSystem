package com.xcreate.usersystem.common.audit;

import java.util.Map;

import tools.jackson.databind.ObjectMapper;

import com.xcreate.usersystem.common.web.ClientInfo;

import jakarta.servlet.http.HttpServletRequest;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipal;

import org.springframework.stereotype.Service;

/** 审计日志记录。 */
@Service
public class AuditService {

	private static final Logger log = LoggerFactory.getLogger(AuditService.class);

	private final AuditLogRepository repository;

	private final ObjectMapper objectMapper;

	public AuditService(AuditLogRepository repository, ObjectMapper objectMapper) {
		this.repository = repository;
		this.objectMapper = objectMapper;
	}

	public void record(AuditEvent event, Map<String, Object> detail) {
		Authentication auth = SecurityContextHolder.getContext().getAuthentication();
		UserPrincipal principal = (auth != null && auth.getPrincipal() instanceof UserPrincipal user) ? user : null;
		record(event, principal == null ? null : principal.getId(), principal == null ? null : principal.getUsername(),
				detail, null);
	}

	public void record(AuditEvent event, User actor, Map<String, Object> detail, HttpServletRequest request) {
		record(event, actor == null ? null : actor.getId(), actor == null ? null : actor.getUsername(), detail, request);
	}

	public void record(AuditEvent event, Long userId, String username, Map<String, Object> detail,
			HttpServletRequest request) {
		AuditLog entry = new AuditLog();
		entry.setEvent(event);
		entry.setUserId(userId);
		entry.setUsername(username);
		if (detail != null && !detail.isEmpty()) {
			try {
				entry.setDetailJson(objectMapper.writeValueAsString(detail));
			}
			catch (Exception ex) {
				log.warn("审计事件序列化失败: {}", event, ex);
			}
		}
		if (request != null) {
			entry.setClientIp(ClientInfo.ip(request));
			entry.setUserAgent(ClientInfo.userAgent(request));
		}
		repository.save(entry);
	}

}
