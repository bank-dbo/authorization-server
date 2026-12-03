package ru.arman.authorization_server.security;

import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import ru.arman.authorization_server.repository.UserRepository;

@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String username)
            throws UsernameNotFoundException {

        UserRepository.UserAccount account = userRepository
                .findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException(
                        "Пользователь не найден"
                ));

        return User.withUsername(account.username())
                .password(account.passwordHash())
                .authorities("ROLE_CUSTOMER")
                .disabled(!account.enabled())
                .accountExpired(!account.accountNonExpired())
                .accountLocked(!account.accountNonLocked())
                .credentialsExpired(!account.credentialsNonExpired())
                .build();
    }
}