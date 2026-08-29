package com.xcreate.usersystem.config;

import java.io.IOException;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * 确保 CSRF token 始终写入 Cookie（XSRF-TOKEN），供管理端/自助端前端读取后在
 * X-XSRF-TOKEN 请求头中回传。
 */
public class CsrfCookieFilter extends OncePerRequestFilter {

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
		if (token != null) {
			// 触发延迟加载，使 CookieCsrfTokenRepository 写出 Cookie
			token.getToken();
		}
		chain.doFilter(request, response);
	}

}
