package ru.arman.authorization_server.config;

import lombok.RequiredArgsConstructor;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import ru.arman.authorization_server.repository.UserRepository;
import ru.arman.authorization_server.service.UserAccountService;

import java.util.UUID;

@Component
@Profile("dev")
@RequiredArgsConstructor
public class TestUserInitializer implements ApplicationRunner {

    private final UserRepository userRepository;
    private final UserAccountService userAccountService;

    @Override
    public void run(ApplicationArguments args) {
        String username = "test-customer";

        if (userRepository.findByUsername(username).isPresent()) {
            return;
        }

        UUID customerId = UUID.fromString(
                "11111111-1111-1111-1111-111111111111"
        );

        userAccountService.createUser(
                username,
                "ChangeMe123!",
                customerId
        );
    }
}