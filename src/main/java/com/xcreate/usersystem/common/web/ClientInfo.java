package com.xcreate.usersystem.common.web;

import jakarta.servlet.http.HttpServletRequest;

/** 客户端信息提取（IP、User-Agent）。配合 server.forward-headers-strategy=framework 使用。 */
public final class ClientInfo {

	private ClientInfo() {
	}

	public static String ip(HttpServletRequest request) {
		String forwarded = request.getHeader("X-Forwarded-For");
		if (forwarded != null && !forwarded.isBlank()) {
			return forwarded.split(",")[0].trim();
		}
		return request.getRemoteAddr();
	}

	public static String userAgent(HttpServletRequest request) {
		String ua = request.getHeader("User-Agent");
		if (ua == null) {
			return "";
		}
		return ua.length() > 300 ? ua.substring(0, 300) : ua;
	}

}
