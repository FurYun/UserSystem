package com.xcreate.usersystem.config;

import java.io.IOException;

import com.xcreate.usersystem.settings.SettingKey;
import com.xcreate.usersystem.settings.SettingsService;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/** HSTS 响应头：开关来自数据库配置（security 设置组），HTTPS 请求时生效。 */
@Component
@Order(0)
public class HstsSettingFilter implements Filter {

	private final SettingsService settings;

	public HstsSettingFilter(SettingsService settings) {
		this.settings = settings;
	}

	@Override
	public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
			throws IOException, ServletException {
		if (request instanceof HttpServletRequest http
				&& response instanceof HttpServletResponse httpResponse && http.isSecure()
				&& settings.getBool(SettingKey.SECURITY_HSTS_ENABLED)) {
			httpResponse.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
		}
		chain.doFilter(request, response);
	}

}
