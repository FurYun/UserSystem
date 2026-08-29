package com.xcreate.usersystem.config;

import java.util.Set;

import com.xcreate.usersystem.keys.SigningKeyService;
import com.xcreate.usersystem.user.Role;
import com.xcreate.usersystem.user.RoleRepository;
import com.xcreate.usersystem.user.User;
import com.xcreate.usersystem.user.UserPrincipalDetailsService;
import com.xcreate.usersystem.user.UserRepository;
import com.xcreate.usersystem.user.UserService;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * 启动引导：确保 JWT 签名密钥存在；创建初始管理员（密码取 ADMIN_INITIAL_PASSWORD，
 * 未设置则随机生成并仅在日志打印一次，且标记必须修改密码）。
 */
@Configuration
public class BootstrapInitializer {

	private static final Logger log = LoggerFactory.getLogger(BootstrapInitializer.class);

	@Bean
	public ApplicationRunner bootstrap(UserRepository userRepository, RoleRepository roleRepository,
			UserService userService, PasswordEncoder passwordEncoder, SigningKeyService signingKeyService,
			UsersystemProperties properties) {
		return args -> {
			signingKeyService.ensureExists();
			seedRoles(roleRepository);
			seedAdmin(userRepository, userService, properties);
		};
	}

	private void seedRoles(RoleRepository roleRepository) {
		if (roleRepository.findByCode(Role.ADMIN).isEmpty()) {
			Role admin = new Role();
			admin.setCode(Role.ADMIN);
			admin.setName("管理员");
			roleRepository.save(admin);
		}
		if (roleRepository.findByCode(Role.USER).isEmpty()) {
			Role user = new Role();
			user.setCode(Role.USER);
			user.setName("普通用户");
			roleRepository.save(user);
		}
	}

	private void seedAdmin(UserRepository userRepository, UserService userService, UsersystemProperties properties) {
		if (userRepository.countByRolesCode(Role.ADMIN) > 0) {
			return;
		}
		boolean generated = !properties.hasAdminInitialPassword();
		String password = generated ? UserService.randomPassword() : properties.adminInitialPassword();
		User admin = userService.adminCreate("admin", null, password, Set.of(Role.ADMIN, Role.USER)).user();
		admin.setMustChangePassword(true);
		userRepository.save(admin);
		if (generated) {
			log.warn("===============================================");
			log.warn("初始管理员账号：admin");
			log.warn("初始管理员密码：{}", password);
			log.warn("该密码仅打印这一次，请立即登录并修改！");
			log.warn("===============================================");
		}
		else {
			log.info("初始管理员 admin 已创建（密码来自 ADMIN_INITIAL_PASSWORD，已标记必须修改）");
		}
	}

}
