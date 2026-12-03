package ru.arman.authorization_server.service;

import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import ru.arman.authorization_server.repository.UserRepository;

import java.util.UUID;

@Service
@RequiredArgsConstructor
public class UserAccountService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public UUID createUser(
            String username,
            String rawPassword,
            UUID customerId
    ) {
        UUID userId = UUID.randomUUID();

        String passwordHash = passwordEncoder.encode(rawPassword);

        userRepository.insertUser(userId, username, customerId);
        userRepository.insertCredentials(userId, passwordHash);

        return userId;
    }
}