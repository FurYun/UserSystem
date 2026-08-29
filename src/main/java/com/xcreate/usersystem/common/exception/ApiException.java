package com.xcreate.usersystem.common.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.ErrorResponseException;

/**
 * 携带 RFC 7807 ProblemDetail 语义的业务异常，由 Spring MVC 默认机制渲染。
 */
public class ApiException extends ErrorResponseException {

	public ApiException(HttpStatus status, String detail) {
		super(status);
		getBody().setDetail(detail);
	}

	public static ApiException badRequest(String detail) {
		return new ApiException(HttpStatus.BAD_REQUEST, detail);
	}

	public static ApiException notFound(String detail) {
		return new ApiException(HttpStatus.NOT_FOUND, detail);
	}

	public static ApiException conflict(String detail) {
		return new ApiException(HttpStatus.CONFLICT, detail);
	}

	public static ApiException locked(String detail) {
		return new ApiException(HttpStatus.LOCKED, detail);
	}

	public static ApiException tooManyRequests(String detail) {
		return new ApiException(HttpStatus.TOO_MANY_REQUESTS, detail);
	}

}
