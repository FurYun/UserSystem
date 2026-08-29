package com.xcreate.usersystem.user;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

public interface PasswordHistoryRepository extends JpaRepository<PasswordHistory, Long> {

	List<PasswordHistory> findTop20ByUserIdOrderByCreatedAtDesc(Long userId);

	void deleteByUserId(Long userId);

}
