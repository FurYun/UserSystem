package com.xcreate.usersystem.api.admin;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditLog;
import com.xcreate.usersystem.common.audit.AuditLogRepository;
import com.xcreate.usersystem.common.web.PageResponse;

import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** 管理端：审计日志查询 /api/v1/admin/audit-logs。 */
@RestController
@RequestMapping("/api/v1/admin/audit-logs")
public class AuditAdminController {

	private final AuditLogRepository repository;

	public AuditAdminController(AuditLogRepository repository) {
		this.repository = repository;
	}

	@GetMapping
	public PageResponse<AuditLog> list(@RequestParam(defaultValue = "0") int page,
			@RequestParam(defaultValue = "20") int size,
			@RequestParam(required = false) AuditEvent event,
			@RequestParam(required = false) String username) {
		PageRequest pageable = PageRequest.of(page, Math.min(size, 100), Sort.by(Sort.Direction.DESC, "id"));
		if (event != null && username != null && !username.isBlank()) {
			return PageResponse.of(repository.findByEventAndUsername(event, username, pageable));
		}
		if (event != null) {
			return PageResponse.of(repository.findByEvent(event, pageable));
		}
		if (username != null && !username.isBlank()) {
			return PageResponse.of(repository.findByUsername(username, pageable));
		}
		return PageResponse.of(repository.findAll(pageable));
	}

}
