package com.xcreate.usersystem.auth.totp;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.warrenstrange.googleauth.GoogleAuthenticator;
import com.warrenstrange.googleauth.GoogleAuthenticatorKey;
import com.warrenstrange.googleauth.GoogleAuthenticatorQRGenerator;

import com.xcreate.usersystem.common.crypto.AesGcm;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;
import com.xcreate.usersystem.user.TotpRecoveryCode;
import com.xcreate.usersystem.user.TotpRecoveryCodeRepository;
import com.xcreate.usersystem.user.User;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * TOTP 两步验证：密钥生成（加密落库）、动态码/恢复码校验、二维码渲染、强制策略。
 */
@Service
public class TotpService {

	private static final SecureRandom RANDOM = new SecureRandom();

	private static final int RECOVERY_CODE_COUNT = 10;

	private static final Duration SETUP_TTL = Duration.ofMinutes(15);

	private static final Duration ATTEMPT_WINDOW = Duration.ofMinutes(15);

	private final GoogleAuthenticator googleAuthenticator;

	private final AesGcm aesGcm;

	private final SettingsService settings;

	private final RateLimitService rateLimit;

	private final StringRedisTemplate redis;

	private final TotpRecoveryCodeRepository recoveryCodeRepository;

	public TotpService(AesGcm aesGcm, SettingsService settings, RateLimitService rateLimit,
			StringRedisTemplate redis, TotpRecoveryCodeRepository recoveryCodeRepository) {
		this.aesGcm = aesGcm;
		this.settings = settings;
		this.rateLimit = rateLimit;
		this.redis = redis;
		this.recoveryCodeRepository = recoveryCodeRepository;
		this.googleAuthenticator = new GoogleAuthenticator();
	}

	// ---------- 设置流程 ----------

	/** 生成新的 TOTP 密钥（尚未启用），返回密钥与 otpauth URI。 */
	public SetupResult beginSetup(User user) {
		GoogleAuthenticatorKey key = googleAuthenticator.createCredentials();
		String secret = key.getKey();
		String otpauth = GoogleAuthenticatorQRGenerator.getOtpAuthURL(settings.getString(SettingKey.GENERAL_SITE_NAME),
				user.getUsername(), key);
		redis.opsForValue().set(setupKey(user.getId()), aesGcm.encrypt(secret), SETUP_TTL);
		return new SetupResult(secret, otpauth, qrDataUri(otpauth));
	}

	public record SetupResult(String secret, String otpauthUrl, String qrImage) {

	}

	/** 用动态码确认并启用 TOTP，返回一次性展示的恢复码。 */
	@Transactional
	public List<String> enable(User user, String code) {
		String encrypted = redis.opsForValue().get(setupKey(user.getId()));
		if (encrypted == null) {
			throw ApiException.badRequest("请先获取新的 TOTP 密钥（已过期或不存在）");
		}
		String secret = aesGcm.decrypt(encrypted);
		verifyCode(user, secret, code);
		user.setTotpSecretEnc(encrypted);
		user.setTotpEnabled(true);
		recoveryCodeRepository.deleteByUserId(user.getId());
		redis.delete(setupKey(user.getId()));
		return createRecoveryCodes(user);
	}

	@Transactional
	public void disable(User user) {
		user.setTotpEnabled(false);
		user.setTotpSecretEnc(null);
		recoveryCodeRepository.deleteByUserId(user.getId());
	}

	/** 重新生成恢复码，返回一次性展示。 */
	@Transactional
	public List<String> regenerateRecoveryCodes(User user) {
		recoveryCodeRepository.deleteByUserId(user.getId());
		return createRecoveryCodes(user);
	}

	// ---------- 登录第二步 ----------

	/** 校验登录动态码：先按 TOTP 动态码校验，未命中再尝试未使用的恢复码。 */
	@Transactional
	public void verifyLoginCode(User user, String code) {
		assertAttemptsAllowed(user);
		String normalized = code == null ? "" : code.trim().replaceAll("\\s", "");
		if (normalized.isEmpty()) {
			throw ApiException.badRequest("请输入动态验证码");
		}
		boolean asRecovery = normalized.length() != 6 || !normalized.chars().allMatch(Character::isDigit);
		if (!asRecovery && verifyTotp(user, normalized)) {
			rateLimit.reset(attemptKey(user.getId()));
			return;
		}
		if (asRecovery && consumeRecoveryCode(user, normalized)) {
			rateLimit.reset(attemptKey(user.getId()));
			return;
		}
		rateLimit.increment(attemptKey(user.getId()), ATTEMPT_WINDOW);
		throw ApiException.badRequest("动态验证码不正确");
	}

	/** 判断某用户是否被策略强制要求 TOTP。 */
	public boolean isRequiredFor(User user, boolean isAdmin) {
		String policy = settings.getString(SettingKey.SECURITY_TOTP_REQUIRED_FOR).trim().toUpperCase();
		return switch (policy) {
			case "ALL" -> true;
			case "ADMIN" -> isAdmin;
			default -> false;
		};
	}

	private void assertAttemptsAllowed(User user) {
		int maxFailures = settings.getInt(SettingKey.SECURITY_LOGIN_MAX_FAILURES);
		if (maxFailures > 0 && rateLimit.current(attemptKey(user.getId())) >= maxFailures) {
			throw ApiException.locked("动态码尝试次数过多，请约 15 分钟后再试");
		}
	}

	private boolean verifyTotp(User user, String code) {
		if (user.getTotpSecretEnc() == null) {
			return false;
		}
		String secret = aesGcm.decrypt(user.getTotpSecretEnc());
		return googleAuthenticator.authorize(secret, Integer.parseInt(code));
	}

	private boolean consumeRecoveryCode(User user, String code) {
		String hash = sha256(code);
		List<TotpRecoveryCode> codes = recoveryCodeRepository.findByUserIdAndUsedAtIsNull(user.getId());
		for (TotpRecoveryCode recovery : codes) {
			if (MessageDigest.isEqual(recovery.getCodeHash().getBytes(), hash.getBytes())) {
				recovery.setUsedAt(java.time.Instant.now());
				recoveryCodeRepository.save(recovery);
				return true;
			}
		}
		return false;
	}

	private List<String> createRecoveryCodes(User user) {
		List<String> plaintext = new ArrayList<>(RECOVERY_CODE_COUNT);
		for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
			String code = String.format("%05d-%05d", RANDOM.nextInt(100000), RANDOM.nextInt(100000));
			plaintext.add(code);
			TotpRecoveryCode record = new TotpRecoveryCode();
			record.setUser(user);
			record.setCodeHash(sha256(code));
			recoveryCodeRepository.save(record);
		}
		return plaintext;
	}

	private void verifyCode(User user, String secret, String code) {
		String normalized = code == null ? "" : code.trim();
		if (!normalized.matches("\\d{6}")) {
			throw ApiException.badRequest("动态码需为 6 位数字");
		}
		try {
			if (!googleAuthenticator.authorize(secret, Integer.parseInt(normalized))) {
				throw ApiException.badRequest("动态码不正确");
			}
		}
		catch (NumberFormatException ex) {
			throw ApiException.badRequest("动态码不正确");
		}
	}

	private String qrDataUri(String otpauthUrl) {
		try {
			BitMatrix matrix = new QRCodeWriter().encode(otpauthUrl, BarcodeFormat.QR_CODE, 240, 240,
					java.util.Map.of(EncodeHintType.MARGIN, 1));
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			MatrixToImageWriter.writeToStream(matrix, "PNG", out);
			return "data:image/png;base64,"
					+ java.util.Base64.getEncoder().encodeToString(out.toByteArray());
		}
		catch (Exception ex) {
			throw new IllegalStateException("二维码生成失败", ex);
		}
	}

	private String setupKey(Long userId) {
		return "totp:setup:" + userId;
	}

	private String attemptKey(Long userId) {
		return "totp:attempts:" + userId;
	}

	private String sha256(String value) {
		try {
			return HexFormat.of()
				.formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes()));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

}
