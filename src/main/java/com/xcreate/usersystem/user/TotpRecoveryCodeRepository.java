package com.xcreate.usersystem.user;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

public interface TotpRecoveryCodeRepository extends JpaRepository<TotpRecoveryCode, Long> {

	List<TotpRecoveryCode> findByUserIdAndUsedAtIsNull(Long userId);

	void deleteByUserId(Long userId);

}
