package com.xcreate.usersystem.api.admin;

import java.util.List;
import java.util.Map;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.keys.SigningKey;
import com.xcreate.usersystem.keys.SigningKeyService;
import com.xcreate.usersystem.user.UserPrincipal;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** 管理端：JWT 签名密钥 /api/v1/admin/signing-keys。 */
@RestController
@RequestMapping("/api/v1/admin/signing-keys")
public class SigningKeyAdminController {

	private final SigningKeyService signingKeyService;

	private final AuditService audit;

	public SigningKeyAdminController(SigningKeyService signingKeyService, AuditService audit) {
		this.signingKeyService = signingKeyService;
		this.audit = audit;
	}

	public record KeyView(String kid, String alg, boolean active, java.time.Instant createdAt,
			java.time.Instant rotatedAt) {

	}

	@GetMapping
	public List<KeyView> list() {
		return signingKeyService.keys()
			.stream()
			.map(k -> new KeyView(k.getKid(), k.getAlg(), k.isActive(), k.getCreatedAt(), k.getRotatedAt()))
			.toList();
	}

	/** 轮换签名密钥：新密钥立即签名，旧密钥保留 JWKS 验签。 */
	@PostMapping("/rotation")
	public ResponseEntity<KeyView> rotate(@AuthenticationPrincipal UserPrincipal actor) {
		signingKeyService.rotate();
		SigningKey newest = signingKeyService.keys().getFirst();
		audit.record(AuditEvent.SIGNING_KEY_ROTATED, null, actor == null ? null : actor.getUsername(),
				Map.of("kid", newest.getKid()), null);
		return ResponseEntity.status(HttpStatus.CREATED)
			.body(new KeyView(newest.getKid(), newest.getAlg(), newest.isActive(), newest.getCreatedAt(),
					newest.getRotatedAt()));
	}

}
