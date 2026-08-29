package com.xcreate.usersystem.settings;

import java.time.Instant;

/** 配置项管理视图（敏感值脱敏）。 */
public record SettingView(String key, String group, String type, String value, boolean sensitive,
		boolean overridden, String[] allowedValues, String description, Instant updatedAt) {

}
