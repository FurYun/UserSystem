package com.xcreate.usersystem.common.web;

import java.util.List;

import org.springframework.data.domain.Page;

/** 标准分页响应体。 */
public record PageResponse<T>(List<T> content, int page, int size, long totalElements, int totalPages) {

	public static <T> PageResponse<T> of(Page<T> page) {
		return new PageResponse<>(page.getContent(), page.getNumber(), page.getSize(), page.getTotalElements(),
				page.getTotalPages());
	}

}
