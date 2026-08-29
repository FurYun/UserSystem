package com.xcreate.usersystem.keys;

import java.time.Instant;

import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** JWT 签名密钥（RSA）。active=false 的历史密钥仅用于验签（JWKS 持续发布）。 */
@Entity
@Table(name = "oauth2_signing_key")
public class SigningKey {

	@Id
	@Column(length = 100)
	private String kid;

	@Column(nullable = false, length = 20)
	private String alg;

	@JdbcTypeCode(SqlTypes.LONGVARCHAR)
	@Column(name = "private_key_pem", nullable = false)
	private String privateKeyPem;

	@JdbcTypeCode(SqlTypes.LONGVARCHAR)
	@Column(name = "public_key_pem", nullable = false)
	private String publicKeyPem;

	@Column(nullable = false)
	private boolean active;

	@Column(name = "created_at", nullable = false)
	private Instant createdAt = Instant.now();

	@Column(name = "rotated_at")
	private Instant rotatedAt;

	public String getKid() {
		return kid;
	}

	public void setKid(String kid) {
		this.kid = kid;
	}

	public String getAlg() {
		return alg;
	}

	public void setAlg(String alg) {
		this.alg = alg;
	}

	public String getPrivateKeyPem() {
		return privateKeyPem;
	}

	public void setPrivateKeyPem(String privateKeyPem) {
		this.privateKeyPem = privateKeyPem;
	}

	public String getPublicKeyPem() {
		return publicKeyPem;
	}

	public void setPublicKeyPem(String publicKeyPem) {
		this.publicKeyPem = publicKeyPem;
	}

	public boolean isActive() {
		return active;
	}

	public void setActive(boolean active) {
		this.active = active;
	}

	public Instant getCreatedAt() {
		return createdAt;
	}

	public Instant getRotatedAt() {
		return rotatedAt;
	}

	public void setRotatedAt(Instant rotatedAt) {
		this.rotatedAt = rotatedAt;
	}

}
