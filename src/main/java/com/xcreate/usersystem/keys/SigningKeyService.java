package com.xcreate.usersystem.keys;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * JWT 签名密钥服务：首次启动自动生成 RSA-2048 密钥入库；
 * 轮换时新密钥生效签名、旧密钥保留验签（JWKS 继续发布，已签发 token 仍可验证）。
 */
@Service
public class SigningKeyService {

	private static final Logger log = LoggerFactory.getLogger(SigningKeyService.class);

	private static final Duration CACHE_TTL = Duration.ofSeconds(60);

	private final SigningKeyRepository repository;

	private volatile List<SigningKey> cachedKeys;

	private volatile Instant loadedAt = Instant.MIN;

	public SigningKeyService(SigningKeyRepository repository) {
		this.repository = repository;
	}

	/** 确保至少存在一把签名密钥（启动时调用）。 */
	@Transactional
	public void ensureExists() {
		if (repository.count() == 0) {
			createAndActivate();
			log.info("已生成初始 JWT 签名密钥");
		}
	}

	/** 轮换签名密钥：旧密钥全部转为验签状态，新密钥用于签名。 */
	@Transactional
	public void rotate() {
		repository.findAllByOrderByActiveDescCreatedAtDesc().forEach(key -> {
			if (key.isActive()) {
				key.setActive(false);
				key.setRotatedAt(Instant.now());
			}
		});
		createAndActivate();
		invalidate();
	}

	public List<SigningKey> keys() {
		List<SigningKey> current = cachedKeys;
		if (current != null && Duration.between(loadedAt, Instant.now()).compareTo(CACHE_TTL) < 0) {
			return current;
		}
		synchronized (this) {
			if (cachedKeys != null && Duration.between(loadedAt, Instant.now()).compareTo(CACHE_TTL) < 0) {
				return cachedKeys;
			}
			cachedKeys = repository.findAllByOrderByActiveDescCreatedAtDesc();
			loadedAt = Instant.now();
			return cachedKeys;
		}
	}

	public void invalidate() {
		synchronized (this) {
			cachedKeys = null;
			loadedAt = Instant.MIN;
		}
	}

	private void createAndActivate() {
		KeyPair pair = generateRsaKeyPair();
		SigningKey key = new SigningKey();
		key.setKid(UUID.randomUUID().toString());
		key.setAlg("RS256");
		key.setPrivateKeyPem(toPem("PRIVATE KEY", pair.getPrivate().getEncoded()));
		key.setPublicKeyPem(toPem("PUBLIC KEY", pair.getPublic().getEncoded()));
		key.setActive(true);
		repository.save(key);
		invalidate();
	}

	private JWK toJwk(SigningKey entity) {
		try {
			PublicKey publicKey = KeyFactory.getInstance("RSA")
				.generatePublic(new X509EncodedKeySpec(fromPem(entity.getPublicKeyPem())));
			PrivateKey privateKey = KeyFactory.getInstance("RSA")
				.generatePrivate(new PKCS8EncodedKeySpec(fromPem(entity.getPrivateKeyPem())));
			return new RSAKey.Builder((java.security.interfaces.RSAPublicKey) publicKey)
				.privateKey(privateKey)
				.keyID(entity.getKid())
				.keyUse(KeyUse.SIGNATURE)
				.algorithm(JWSAlgorithm.RS256)
				.build();
		}
		catch (Exception ex) {
			throw new IllegalStateException("签名密钥解析失败: " + entity.getKid(), ex);
		}
	}

	/** 供 SAS 与 JwtDecoder 使用的 JWKSource：active 密钥排前用于签名，全部密钥都可用于验签/JWKS。 */
	public JWKSource<SecurityContext> jwkSource() {
		return (jwkSelector, context) -> {
			List<JWK> jwks = keys().stream().map(this::toJwk).toList();
			return jwkSelector.select(new JWKSet(jwks));
		};
	}

	private static KeyPair generateRsaKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			return generator.generateKeyPair();
		}
		catch (Exception ex) {
			throw new IllegalStateException("生成 RSA 密钥失败", ex);
		}
	}

	private static String toPem(String type, byte[] der) {
		String base64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der);
		return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----";
	}

	private static byte[] fromPem(String pem) {
		String base64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
		return Base64.getDecoder().decode(base64);
	}

}
