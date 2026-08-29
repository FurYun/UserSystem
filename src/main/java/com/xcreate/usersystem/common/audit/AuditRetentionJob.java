package com.xcreate.usersystem.common.audit;

import java.time.Duration;
import java.time.Instant;

import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** 审计日志按保留天数清理（默认每天 03:30 执行，天数来自配置）。 */
@Component
public class AuditRetentionJob {

	private static final Logger log = LoggerFactory.getLogger(AuditRetentionJob.class);

	private final AuditLogRepository repository;

	private final SettingsService settings;

	public AuditRetentionJob(AuditLogRepository repository, SettingsService settings) {
		this.repository = repository;
		this.settings = settings;
	}

	@Scheduled(cron = "0 30 3 * * *")
	@Transactional
	public void cleanup() {
		int days = settings.getInt(SettingKey.SECURITY_AUDIT_RETENTION_DAYS);
		if (days <= 0) {
			return;
		}
		long deleted = repository.deleteByCreatedAtBefore(Instant.now().minus(Duration.ofDays(days)));
		if (deleted > 0) {
			log.info("已清理 {} 条过期审计日志（保留 {} 天）", deleted, days);
		}
	}

}
