package com.xcreate.usersystem.common.ratelimit;

import java.time.Duration;

import com.xcreate.usersystem.common.exception.ApiException;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

/**
 * 基于 Redis 计数器的简单限流（INCR + EXPIRE 原子化由 Lua 保证，此处用 increment + expire 近似）。
 */
@Service
public class RateLimitService {

	private final StringRedisTemplate redis;

	public RateLimitService(StringRedisTemplate redis) {
		this.redis = redis;
	}

	/** 自增计数；首次自增时设置窗口 TTL。返回当前计数。 */
	public long increment(String key, Duration window) {
		Long count = redis.opsForValue().increment(key);
		if (count != null && count == 1L) {
			redis.expire(key, window);
		}
		return count == null ? 0L : count;
	}

	public long current(String key) {
		String value = redis.opsForValue().get(key);
		return value == null ? 0L : Long.parseLong(value);
	}

	public void reset(String key) {
		redis.delete(key);
	}

	/** 限流检查：超过上限抛 429。 */
	public void checkAbove(String key, long limit, String message) {
		if (limit > 0 && current(key) >= limit) {
			throw ApiException.tooManyRequests(message);
		}
	}

	/** 锁定检查：达到阈值抛 423。 */
	public void checkLocked(String key, long threshold, String message) {
		if (threshold > 0 && current(key) >= threshold) {
			throw ApiException.locked(message);
		}
	}

}
