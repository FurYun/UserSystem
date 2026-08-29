package com.xcreate.usersystem.common.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesGcmTest {

	private static byte[] sha256(String value) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

	private final AesGcm aesGcm = new AesGcm(sha256("test-key"));

	@Test
	void encryptAndDecryptRoundtrip() {
		String plaintext = "smtp-password-密码-123!@#";
		String ciphertext = aesGcm.encrypt(plaintext);
		assertThat(ciphertext).isNotEqualTo(plaintext);
		assertThat(aesGcm.decrypt(ciphertext)).isEqualTo(plaintext);
	}

	@Test
	void samePlaintextYieldsDifferentCiphertext() {
		assertThat(aesGcm.encrypt("secret")).isNotEqualTo(aesGcm.encrypt("secret"));
	}

	@Test
	void tamperedCiphertextFailsToDecrypt() {
		String ciphertext = aesGcm.encrypt("secret");
		byte[] bytes = Base64.getDecoder().decode(ciphertext);
		bytes[bytes.length - 1] ^= 1;
		String tampered = Base64.getEncoder().encodeToString(bytes);
		assertThatThrownBy(() -> aesGcm.decrypt(tampered)).isInstanceOf(IllegalStateException.class);
	}

	@Test
	void wrongKeyFailsToDecrypt() {
		AesGcm other = new AesGcm(sha256("other-key"));
		assertThatThrownBy(() -> other.decrypt(aesGcm.encrypt("secret")))
			.isInstanceOf(IllegalStateException.class);
	}

	@Test
	void rejectsNon256BitKey() {
		assertThatThrownBy(() -> new AesGcm(new byte[16])).isInstanceOf(IllegalArgumentException.class);
	}

}
