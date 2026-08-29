package com.xcreate.usersystem.auth.external;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

public interface ExternalIdentityRepository extends JpaRepository<ExternalIdentity, Long> {

	Optional<ExternalIdentity> findByProviderAndProviderUserId(String provider, String providerUserId);

	List<ExternalIdentity> findByUserId(Long userId);

	void deleteByUserIdAndProvider(Long userId, String provider);

}
