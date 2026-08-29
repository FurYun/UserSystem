package com.xcreate.usersystem.user;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UserPrincipalDetailsService implements UserDetailsService {

	private final UserRepository userRepository;

	private final UserAuthorities userAuthorities;

	public UserPrincipalDetailsService(UserRepository userRepository, UserAuthorities userAuthorities) {
		this.userRepository = userRepository;
		this.userAuthorities = userAuthorities;
	}

	@Override
	@Transactional(readOnly = true)
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		User user = userRepository.findByUsername(username)
			.orElseThrow(() -> new UsernameNotFoundException("用户不存在"));
		return UserPrincipal.from(user, userAuthorities.of(user));
	}

}
