package ru.arman.authorization_server.config;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import ru.arman.authorization_server.repository.UserRepository;

import java.util.List;

@Configuration
@RequiredArgsConstructor
public class JwtTokenCustomizerConfig {

    private final UserRepository userRepository;

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer() {
        return context -> {
            String username = context.getPrincipal().getName();

            UserRepository.UserAccount account = userRepository
                    .findByUsername(username)
                    .orElseThrow(() -> new IllegalStateException(
                            "Учётная запись пользователя не найдена"
                    ));

            context.getClaims()
                    .subject(account.id().toString())
                    .claim("customerId", account.customerId().toString());

            if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                context.getClaims().audience(
                        List.of("bank-api")
                );
            }
        };
    }
}