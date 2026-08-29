package com.xcreate.usersystem.user;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.xcreate.usersystem.common.audit.AuditEvent;
import com.xcreate.usersystem.common.audit.AuditService;
import com.xcreate.usersystem.common.exception.ApiException;
import com.xcreate.usersystem.common.ratelimit.RateLimitService;
import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

/** 用户领域服务：注册、资料、密码生命周期、管理端操作。 */
@Service
public class UserService {

	private static final SecureRandom RANDOM = new SecureRandom();

	private static final String PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";

	private final UserRepository userRepository;

	private final RoleRepository roleRepository;

	private final PasswordHistoryRepository passwordHistoryRepository;

	private final PasswordEncoder passwordEncoder;

	private final PasswordPolicy passwordPolicy;

	private final SettingsService settings;

	private final RateLimitService rateLimit;

	private final AuditService audit;

	public UserService(UserRepository userRepository, RoleRepository roleRepository,
			PasswordHistoryRepository passwordHistoryRepository, PasswordEncoder passwordEncoder,
			PasswordPolicy passwordPolicy, SettingsService settings, RateLimitService rateLimit,
			AuditService audit) {
		this.userRepository = userRepository;
		this.roleRepository = roleRepository;
		this.passwordHistoryRepository = passwordHistoryRepository;
		this.passwordEncoder = passwordEncoder;
		this.passwordPolicy = passwordPolicy;
		this.settings = settings;
		this.rateLimit = rateLimit;
		this.audit = audit;
	}

	// ---------- 注册 ----------

	@Transactional
	public User register(String username, String email, String rawPassword) {
		if (!settings.getBool(SettingKey.GENERAL_REGISTRATION_ENABLED)) {
			throw ApiException.conflict("站点已关闭自助注册");
		}
		passwordPolicy.validate(username, rawPassword);
		if (userRepository.existsByUsernameIgnoreCase(username)) {
			throw ApiException.conflict("用户名已被占用");
		}
		if (StringUtils.hasText(email) && userRepository.existsByEmailIgnoreCase(email)) {
			throw ApiException.conflict("邮箱已被占用");
		}
		User user = new User();
		user.setUsername(username.trim());
		user.setEmail(StringUtils.hasText(email) ? email.trim().toLowerCase(Locale.ROOT) : null);
		setPassword(user, rawPassword);
		Role userRole = roleRepository.findByCode(Role.USER).orElseThrow();
		user.getRoles().add(userRole);
		User saved = userRepository.save(user);
		audit.record(AuditEvent.USER_CREATED, saved, Map.of("via", "self-registration"), null);
		return saved;
	}

	// ---------- 管理端 ----------

	/** 创建结果：generatedPassword 仅在服务端生成密码时返回一次（明文不落库）。 */
	public record CreatedUser(User user, String generatedPassword) {

	}

	@Transactional
	public CreatedUser adminCreate(String username, String email, String rawPassword, Set<String> roleCodes) {
		if (userRepository.existsByUsernameIgnoreCase(username)) {
			throw ApiException.conflict("用户名已被占用");
		}
		if (StringUtils.hasText(email) && userRepository.existsByEmailIgnoreCase(email)) {
			throw ApiException.conflict("邮箱已被占用");
		}
		boolean generated = !StringUtils.hasText(rawPassword);
		String password = generated ? randomPassword() : rawPassword;
		passwordPolicy.validate(username, password);
		User user = new User();
		user.setUsername(username.trim());
		user.setEmail(StringUtils.hasText(email) ? email.trim().toLowerCase(Locale.ROOT) : null);
		setPassword(user, password);
		user.setMustChangePassword(generated);
		applyRoles(user, roleCodes == null || roleCodes.isEmpty() ? Set.of(Role.USER) : roleCodes);
		userRepository.save(user);
		return new CreatedUser(user, generated ? password : null);
	}

	@Transactional
	public void updateProfile(User user, String email, String phone, String displayName, String avatarUrl) {
		if (StringUtils.hasText(email)) {
			String normalized = email.trim().toLowerCase(Locale.ROOT);
			userRepository.findByEmailIgnoreCase(normalized)
				.filter(other -> !other.getId().equals(user.getId()))
				.ifPresent(other -> {
					throw ApiException.conflict("邮箱已被其他用户占用");
				});
			user.setEmail(normalized);
		}
		if (phone != null) {
			user.setPhone(phone.isBlank() ? null : phone.trim());
		}
		if (displayName != null) {
			user.setDisplayName(displayName.isBlank() ? null : displayName.trim());
		}
		if (avatarUrl != null) {
			user.setAvatarUrl(avatarUrl.isBlank() ? null : avatarUrl.trim());
		}
		userRepository.save(user);
	}

	@Transactional
	public void adminUpdate(Long userId, String email, String phone, String displayName, Set<String> roleCodes) {
		User user = userRepository.findById(userId).orElseThrow(() -> ApiException.notFound("用户不存在"));
		updateProfile(user, email, phone, displayName, null);
		if (roleCodes != null && !roleCodes.isEmpty()) {
			applyRoles(user, roleCodes);
		}
		userRepository.save(user);
		audit.record(AuditEvent.USER_UPDATED, user, null, null);
	}

	@Transactional
	public void changeStatus(User actor, Long userId, UserStatus status) {
		User user = userRepository.findById(userId).orElseThrow(() -> ApiException.notFound("用户不存在"));
		user.setStatus(status);
		userRepository.save(user);
		rateLimit.reset("login:fail:user:" + user.getUsername().toLowerCase(Locale.ROOT));
		audit.record(AuditEvent.USER_STATUS_CHANGED, user, Map.of("status", status.name(), "by",
				actor == null ? "system" : actor.getUsername()), null);
	}

	@Transactional
	public void adminDelete(User actor, Long userId) {
		if (actor != null && actor.getId().equals(userId)) {
			throw ApiException.conflict("不能删除当前登录账号");
		}
		User user = userRepository.findById(userId).orElseThrow(() -> ApiException.notFound("用户不存在"));
		passwordHistoryRepository.deleteByUserId(userId);
		userRepository.delete(user);
		audit.record(AuditEvent.USER_DELETED, user, null, null);
	}

	// ---------- 密码 ----------

	@Transactional
	public void changePassword(User actor, String currentPassword, String newPassword) {
		User user = userRepository.findById(actor.getId()).orElseThrow(() -> ApiException.notFound("用户不存在"));
		if (!passwordEncoder.matches(currentPassword, user.getPasswordHash())) {
			throw ApiException.badRequest("当前密码不正确");
		}
		applyNewPassword(user, newPassword);
		audit.record(AuditEvent.PASSWORD_CHANGED, user, null, null);
	}

	/** 管理端重置密码：返回生成的临时密码（仅当未显式指定时）。 */
	@Transactional
	public String adminResetPassword(Long userId, String newPassword) {
		User user = userRepository.findById(userId).orElseThrow(() -> ApiException.notFound("用户不存在"));
		boolean generated = !StringUtils.hasText(newPassword);
		String password = generated ? randomPassword() : newPassword;
		applyNewPassword(user, password);
		user.setMustChangePassword(generated);
		userRepository.save(user);
		audit.record(AuditEvent.USER_PASSWORD_RESET, user, null, null);
		return generated ? password : null;
	}

	/** 校验密码是否过期（登录时调用）。 */
	public boolean isPasswordExpired(User user) {
		int maxAgeDays = settings.getInt(SettingKey.SECURITY_PASSWORD_MAX_AGE_DAYS);
		if (maxAgeDays <= 0) {
			return false;
		}
		return user.getPasswordChangedAt().isBefore(Instant.now().minus(Duration.ofDays(maxAgeDays)));
	}

	@Transactional
	public void applyNewPassword(User user, String newPassword) {
		passwordPolicy.validate(user.getUsername(), newPassword);
		int historyCount = settings.getInt(SettingKey.SECURITY_PASSWORD_HISTORY_COUNT);
		if (historyCount > 0) {
			List<PasswordHistory> history = passwordHistoryRepository
				.findTop20ByUserIdOrderByCreatedAtDesc(user.getId());
			boolean reused = history.stream()
				.limit(historyCount)
				.anyMatch(h -> passwordEncoder.matches(newPassword, h.getPasswordHash()));
			if (reused || passwordEncoder.matches(newPassword, user.getPasswordHash())) {
				throw ApiException.badRequest("不能与最近使用的密码重复");
			}
		}
		PasswordHistory record = new PasswordHistory();
		record.setUser(user);
		record.setPasswordHash(user.getPasswordHash());
		passwordHistoryRepository.save(record);
		user.setPasswordHash(passwordEncoder.encode(newPassword));
		user.setPasswordChangedAt(Instant.now());
		user.setMustChangePassword(false);
		userRepository.save(user);
	}

	private void setPassword(User user, String rawPassword) {
		user.setPasswordHash(passwordEncoder.encode(rawPassword));
		user.setPasswordChangedAt(Instant.now());
	}

	private void applyRoles(User user, Set<String> roleCodes) {
		user.getRoles().clear();
		roleCodes.forEach(code -> {
			Role role = roleRepository.findByCode(code)
				.orElseThrow(() -> ApiException.badRequest("未知角色：" + code));
			user.getRoles().add(role);
		});
	}

	// ---------- 查询 ----------

	@Transactional(readOnly = true)
	public Page<User> search(String keyword, UserStatus status, int page, int size) {
		if (StringUtils.hasText(keyword)) {
			return userRepository.findByUsernameContainingIgnoreCaseOrEmailContainingIgnoreCase(keyword.trim(),
					keyword.trim(), PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "id")));
		}
		Specification<User> spec = (status == null) ? null
				: (root, query, cb) -> cb.equal(root.get("status"), status);
		return userRepository.findAll(spec, PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "id")));
	}

	/** 生成必含大小写、数字与特殊字符的 20 位随机密码，保证满足可开启的全部策略项。 */
	public static String randomPassword() {
		StringBuilder sb = new StringBuilder(20);
		sb.append('K').append('m').append('7').append('-');
		for (int i = 4; i < 20; i++) {
			sb.append(PASSWORD_ALPHABET.charAt(RANDOM.nextInt(PASSWORD_ALPHABET.length())));
		}
		char[] chars = sb.toString().toCharArray();
		for (int i = chars.length - 1; i > 0; i--) {
			int j = RANDOM.nextInt(i + 1);
			char tmp = chars[i];
			chars[i] = chars[j];
			chars[j] = tmp;
		}
		return new String(chars);
	}

}
