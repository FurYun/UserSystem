package com.xcreate.usersystem.settings;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.xcreate.usersystem.common.crypto.AesGcm;
import com.xcreate.usersystem.common.exception.ApiException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * 运行期配置服务：数据库覆盖值 + 代码默认值，带短 TTL 缓存。
 * 敏感项落库前经 AES-256-GCM 加密，读取时解密；对外展示时脱敏。
 */
@Service
public class SettingsService {

	private static final Logger log = LoggerFactory.getLogger(SettingsService.class);

	private static final Duration CACHE_TTL = Duration.ofSeconds(30);

	private final SystemSettingRepository repository;

	private final AesGcm aesGcm;

	private volatile Map<String, SystemSetting> overrides;

	private volatile Instant loadedAt = Instant.MIN;

	public SettingsService(SystemSettingRepository repository, AesGcm aesGcm) {
		this.repository = repository;
		this.aesGcm = aesGcm;
	}

	public String getString(SettingKey key) {
		String raw = rawValue(key);
		return raw == null ? key.defaultValue() : raw;
	}

	public int getInt(SettingKey key) {
		String raw = rawValue(key);
		if (raw == null || raw.isBlank()) {
			return Integer.parseInt(key.defaultValue());
		}
		try {
			return Integer.parseInt(raw.trim());
		}
		catch (NumberFormatException ex) {
			log.warn("配置 {} 的值 {} 不是合法整数，回退默认值", key.key(), raw);
			return Integer.parseInt(key.defaultValue());
		}
	}

	public boolean getBool(SettingKey key) {
		String raw = rawValue(key);
		if (raw == null || raw.isBlank()) {
			return Boolean.parseBoolean(key.defaultValue());
		}
		return raw.trim().equalsIgnoreCase("true") || raw.trim().equals("1");
	}

	/** 判断配置值是否等于给定的选项（用于 ENUM 类型，大小写不敏感）。 */
	public boolean is(SettingKey key, String expected) {
		return getString(key).trim().equalsIgnoreCase(expected);
	}

	/** 管理端视图：全部配置项的有效值（敏感项脱敏）。 */
	public List<SettingView> list() {
		Map<String, SystemSetting> current = overrides();
		return Arrays.stream(SettingKey.values())
			.map(key -> {
				SystemSetting override = current.get(key.key());
				String effective = rawValue(key);
				if (effective == null) {
					effective = key.defaultValue();
				}
				String shown = key.sensitive() ? "******" : effective;
				return new SettingView(key.key(), key.group(), key.type().name(), shown, key.sensitive(),
						override != null, key.allowedValues(), key.description(),
						override == null ? null : override.getUpdatedAt());
			})
			.sorted(Comparator.comparing(SettingView::group).thenComparing(SettingView::key))
			.toList();
	}

	@Transactional
	public void update(SettingKey key, String value, String updatedBy) {
		validate(key, value);
		SystemSetting entity = repository.findById(key.key()).orElseGet(() -> {
			SystemSetting created = new SystemSetting();
			created.setSettingKey(key.key());
			return created;
		});
		if (key.sensitive() && value != null && !value.isBlank()) {
			entity.setValueText(aesGcm.encrypt(value));
			entity.setEncrypted(true);
		}
		else {
			entity.setValueText(value);
			entity.setEncrypted(false);
		}
		entity.setUpdatedBy(updatedBy);
		entity.setUpdatedAt(Instant.now());
		entity.setVersion(entity.getVersion() + 1);
		repository.save(entity);
		invalidate();
	}

	private void validate(SettingKey key, String value) {
		if (value == null) {
			throw ApiException.badRequest("配置值不能为空");
		}
		switch (key.type()) {
			case INT -> {
				try {
					Integer.parseInt(value.trim());
				}
				catch (NumberFormatException ex) {
					throw ApiException.badRequest("配置 " + key.key() + " 需要整数");
				}
			}
			case BOOL -> {
				if (!value.trim().equalsIgnoreCase("true") && !value.trim().equalsIgnoreCase("false")) {
					throw ApiException.badRequest("配置 " + key.key() + " 需要为 true 或 false");
				}
			}
			case ENUM -> {
				if (key.allowedValues().length > 0 && !containsIgnoreCase(key.allowedValues(), value.trim())) {
					throw ApiException.badRequest("配置 " + key.key() + " 的合法取值：" + String.join("/", key.allowedValues()));
				}
			}
			case STRING -> {
			}
		}
	}

	private boolean containsIgnoreCase(String[] values, String candidate) {
		for (String v : values) {
			if (v.trim().equalsIgnoreCase(candidate)) {
				return true;
			}
		}
		return false;
	}

	private String rawValue(SettingKey key) {
		SystemSetting override = overrides().get(key.key());
		if (override == null) {
			return null;
		}
		if (override.isEncrypted()) {
			return aesGcm.decrypt(override.getValueText());
		}
		return override.getValueText();
	}

	private Map<String, SystemSetting> overrides() {
		Map<String, SystemSetting> current = overrides;
		if (current != null && Duration.between(loadedAt, Instant.now()).compareTo(CACHE_TTL) < 0) {
			return current;
		}
		synchronized (this) {
			if (overrides != null && Duration.between(loadedAt, Instant.now()).compareTo(CACHE_TTL) < 0) {
				return overrides;
			}
			Map<String, SystemSetting> fresh = new HashMap<>();
			repository.findAll().forEach(s -> fresh.put(s.getSettingKey(), s));
			overrides = fresh;
			loadedAt = Instant.now();
			return fresh;
		}
	}

	public void invalidate() {
		synchronized (this) {
			overrides = null;
			loadedAt = Instant.MIN;
		}
	}

}
