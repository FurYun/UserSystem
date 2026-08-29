package com.xcreate.usersystem.common.audit;

import java.time.Instant;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {

	Page<AuditLog> findByEvent(AuditEvent event, Pageable pageable);

	Page<AuditLog> findByUsername(String username, Pageable pageable);

	Page<AuditLog> findByEventAndUsername(AuditEvent event, String username, Pageable pageable);

	long deleteByCreatedAtBefore(Instant cutoff);

}
