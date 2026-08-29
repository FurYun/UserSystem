package com.xcreate.usersystem.api.admin;

import java.util.List;
import java.util.Map;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.mail.MailService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingView;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.UserPrincipal;

import jakarta.validation.constraints.NotBlank;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 管理端：运行期系统配置 /api/v1/admin/settings。 */
@RestController
@RequestMapping("/api/v1/admin/settings")
@Validated
public class SettingsAdminController {

	public record UpdateRequest(@NotBlank String value) {

	}

	public record MailTestRequest(@jakarta.validation.constraints.Email @NotBlank String to) {

	}

	private final SettingsService settingsService;

	private final MailService mailService;

	private final AuditService audit;

	public SettingsAdminController(SettingsService settingsService, MailService mailService, AuditService audit) {
		this.settingsService = settingsService;
		this.mailService = mailService;
		this.audit = audit;
	}

	@GetMapping
	public List<SettingView> list() {
		return settingsService.list();
	}

	@PutMapping("/{key}")
	public SettingView update(@PathVariable String key, @Validated @RequestBody UpdateRequest body,
			@AuthenticationPrincipal UserPrincipal actor) {
		SettingKey settingKey = SettingKey.valueOfKey(key);
		if (settingKey == null) {
			throw ApiException.notFound("配置项不存在：" + key);
		}
		settingsService.update(settingKey, body.value(), actor == null ? null : actor.getUsername());
		audit.record(AuditEvent.SETTINGS_UPDATED, null, actor == null ? null : actor.getUsername(),
				Map.of("key", key), null);
		return settingsService.list().stream().filter(v -> v.key().equals(key)).findFirst().orElseThrow();
	}

	@PostMapping("/mail/test")
	public ResponseEntity<Void> testMail(@Validated @RequestBody MailTestRequest body) {
		if (!mailService.isEnabled()) {
			throw ApiException.conflict("邮件功能未启用（mail.enabled 或 mail.host 未配置）");
		}
		mailService.sendTestMail(body.to());
		audit.record(AuditEvent.MAIL_TESTED, Map.of("to", body.to()));
		return ResponseEntity.accepted().build();
	}

}
