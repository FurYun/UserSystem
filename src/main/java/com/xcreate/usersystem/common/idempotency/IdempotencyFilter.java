package com.xcreate.usersystem.common.idempotency;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

import com.xcreate.usersystem.common.exception.ApiException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingResponseWrapper;

/**
 * Idempotency-Key 幂等过滤器（RFC 草案 / Stripe 风格）。
 *
 * <p>仅作用于 {@link #IDEMPOTENT_PATHS} 中的 POST 创建类端点：请求携带 Idempotency-Key 头时，
 * 同一（主体 + 路径 + 键）的重复请求直接回放缓存响应；键相同而请求体不同返回 409。
 * 响应快照在 Redis 保存 24 小时。未携带该头的请求行为不变。
 */
@Component
public class IdempotencyFilter extends OncePerRequestFilter {

	public static final String HEADER = "Idempotency-Key";

	private static final Duration RECORD_TTL = Duration.ofHours(24);

	/** 幂等保护的创建类 POST 端点。 */
	private static final Set<String> IDEMPOTENT_PATHS = Set.of("/api/v1/registrations", "/api/v1/admin/users",
			"/api/v1/admin/clients", "/api/v1/me/email/verification-code", "/api/v1/password-reset-requests");

	private final StringRedisTemplate redis;

	private final ObjectMapper objectMapper;

	public IdempotencyFilter(StringRedisTemplate redis, ObjectMapper objectMapper) {
		this.redis = redis;
		this.objectMapper = objectMapper;
	}

	@Override
	protected boolean shouldNotFilter(HttpServletRequest request) {
		if (!"POST".equalsIgnoreCase(request.getMethod())
				|| !IDEMPOTENT_PATHS.contains(request.getRequestURI())) {
			return true;
		}
		return !StringUtils.hasText(request.getHeader(HEADER));
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		String key = request.getHeader(HEADER).trim();
		if (key.length() > 200) {
			throw ApiException.badRequest("Idempotency-Key 过长");
		}
		CachedBodyRequestWrapper wrappedRequest = new CachedBodyRequestWrapper(request);
		String redisKey = "idem:" + sha256(scope(wrappedRequest) + ":" + key);
		String requestHash = sha256(new String(wrappedRequest.getCachedBody(), StandardCharsets.UTF_8));

		String cached = redis.opsForValue().get(redisKey);
		if (cached != null) {
			JsonNode record = objectMapper.readTree(cached);
			if (!requestHash.equals(record.path("requestHash").asText())) {
				throw ApiException.conflict("Idempotency-Key 已被不同的请求体使用");
			}
			replay(record, response);
			return;
		}

		ContentCachingResponseWrapper wrappedResponse = new ContentCachingResponseWrapper(response);
		chain.doFilter(wrappedRequest, wrappedResponse);

		int status = wrappedResponse.getStatus();
		if (status < 500) {
			ObjectNode record = JsonNodeFactory.instance.objectNode();
			record.put("requestHash", requestHash);
			record.put("status", status);
			record.put("contentType", StringUtils.hasText(wrappedResponse.getContentType())
					? wrappedResponse.getContentType() : MediaType.APPLICATION_JSON_VALUE);
			record.put("body", Base64.getEncoder().encodeToString(wrappedResponse.getContentAsByteArray()));
			redis.opsForValue().set(redisKey, objectMapper.writeValueAsString(record), RECORD_TTL);
		}
		wrappedResponse.copyBodyToResponse();
	}

	private void replay(JsonNode record, HttpServletResponse response) throws IOException {
		response.setStatus(record.path("status").asInt(HttpStatus.OK.value()));
		response.setContentType(record.path("contentType").asText(MediaType.APPLICATION_JSON_VALUE));
		response.setHeader("X-Idempotent-Replayed", "true");
		response.getOutputStream().write(Base64.getDecoder().decode(record.path("body").asText("")));
	}

	private String scope(HttpServletRequest request) {
		Authentication auth = SecurityContextHolder.getContext().getAuthentication();
		String principal = auth != null && auth.getName() != null ? auth.getName() : "anonymous";
		return principal + ":" + request.getRequestURI();
	}

	private String sha256(String value) {
		try {
			return HexFormat.of()
				.formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

	/** 缓存请求体，保证重复读取（幂等哈希 + 业务处理）互不干扰。 */
	private static final class CachedBodyRequestWrapper extends HttpServletRequestWrapper {

		private final byte[] cachedBody;

		CachedBodyRequestWrapper(HttpServletRequest request) throws IOException {
			super(request);
			this.cachedBody = request.getInputStream().readAllBytes();
		}

		byte[] getCachedBody() {
			return cachedBody;
		}

		@Override
		public ServletInputStream getInputStream() {
			return new ServletInputStream() {

				private int position = 0;

				@Override
				public boolean isFinished() {
					return position >= cachedBody.length;
				}

				@Override
				public boolean isReady() {
					return true;
				}

				@Override
				public void setReadListener(ReadListener listener) {
					throw new UnsupportedOperationException();
				}

				@Override
				public int read() {
					return isFinished() ? -1 : (cachedBody[position++] & 0xFF);
				}
			};
		}

	}

}
