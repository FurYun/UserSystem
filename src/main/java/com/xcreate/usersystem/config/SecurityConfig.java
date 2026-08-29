package com.xcreate.usersystem.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;

import com.xcreate.usersystem.auth.external.LinkingOAuth2UserService;
import com.xcreate.usersystem.auth.login.LoginFailureHandler;
import com.xcreate.usersystem.auth.login.LoginSuccessHandler;

/**
 * 应用侧安全链：管理 API / 自助 API / 浏览器页面（登录、同意、设备验证、第三方登录）。
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

	// ---------- 管理 API ----------

	@Bean
	@Order(2)
	public SecurityFilterChain adminApiSecurityFilterChain(HttpSecurity http) throws Exception {
		http.securityMatcher("/api/v1/admin/**")
			.authorizeHttpRequests(authorize -> authorize.anyRequest().hasRole("ADMIN"))
			.csrf(csrf -> csrf.csrfTokenRepository(csrfTokenRepository())
				.csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler()))
			.cors(Customizer.withDefaults())
			.addFilterAfter(new CsrfCookieFilter(), CsrfFilter.class)
			.exceptionHandling(
					exceptions -> exceptions.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
			.headers(headers -> headers
				.referrerPolicy(referrer -> referrer
					.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
				.contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'")));
		return http.build();
	}

	// ---------- 自助 API ----------

	@Bean
	@Order(3)
	public SecurityFilterChain apiSecurityFilterChain(HttpSecurity http) throws Exception {
		http.securityMatcher("/api/v1/**")
			.authorizeHttpRequests(authorize -> authorize
				.requestMatchers(HttpMethod.POST, "/api/v1/session", "/api/v1/session/verification",
						"/api/v1/registrations", "/api/v1/password-reset-requests", "/api/v1/password-resets")
				.permitAll()
				.requestMatchers(HttpMethod.GET, "/api/v1/csrf", "/api/v1/captcha/**")
				.permitAll()
				.anyRequest()
				.authenticated())
			.csrf(csrf -> csrf.csrfTokenRepository(csrfTokenRepository())
				.csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler()))
			.cors(Customizer.withDefaults())
			.addFilterAfter(new CsrfCookieFilter(), CsrfFilter.class)
			.exceptionHandling(
					exceptions -> exceptions.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
			.headers(headers -> headers
				.referrerPolicy(referrer -> referrer
					.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
				.contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'")));
		return http.build();
	}

	// ---------- 浏览器页面（登录 / 同意 / 设备验证 / 静态资源） ----------

	@Bean
	@Order(Ordered.LOWEST_PRECEDENCE)
	public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http, LoginSuccessHandler loginSuccessHandler,
			LoginFailureHandler loginFailureHandler, LinkingOAuth2UserService linkingOAuth2UserService)
			throws Exception {
		http.authorizeHttpRequests(authorize -> authorize
			.requestMatchers("/login", "/login/totp", "/login/totp-setup", "/error", "/css/**", "/favicon.ico")
			.permitAll()
			.anyRequest()
			.authenticated())
			.csrf(csrf -> csrf.csrfTokenRepository(csrfTokenRepository())
				.csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler()))
			.addFilterAfter(new CsrfCookieFilter(), CsrfFilter.class)
			.formLogin(
					form -> form.loginPage("/login").successHandler(loginSuccessHandler).failureHandler(loginFailureHandler))
			.oauth2Login(oauth2 -> oauth2.loginPage("/login")
				.successHandler(loginSuccessHandler)
				.failureHandler(loginFailureHandler)
				.userInfoEndpoint(userInfo -> userInfo.userService(linkingOAuth2UserService)))
			.logout(logout -> logout.logoutUrl("/logout").logoutSuccessUrl("/login?logout"))
			.headers(headers -> headers
				.referrerPolicy(referrer -> referrer
					.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
				.contentSecurityPolicy(csp -> csp
					.policyDirectives("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")));
		return http.build();
	}

	private CookieCsrfTokenRepository csrfTokenRepository() {
		return CookieCsrfTokenRepository.withHttpOnlyFalse();
	}

}
