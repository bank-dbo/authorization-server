
package ru.arman.authorization_server.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.util.UUID;

@Configuration
public class RegisteredClientConfig {

    @Bean
    public ApplicationRunner registeredClientInitializer(
            RegisteredClientRepository registeredClientRepository,
            @Value("${app.oauth2.client.redirect-uris}") String redirectUris
    ) {
        return args -> {
            String clientId = "bank-web-client";

            if (registeredClientRepository.findByClientId(clientId) != null) {
                return;
            }

            RegisteredClient.Builder clientBuilder = RegisteredClient
                    .withId(UUID.randomUUID().toString())
                    .clientId(clientId)
                    .clientName("Bank Web Application")
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN);

            for (String redirectUri : redirectUris.split(",")) {
                String trimmedUri = redirectUri.trim();

                if (!trimmedUri.isBlank()) {
                    clientBuilder.redirectUri(trimmedUri);
                }
            }

            RegisteredClient registeredClient = clientBuilder
                    .scope("openid")
                    .scope("profile")
                    .scope("profile.read")
                    .scope("profile.write")
                    .scope("contacts.read")
                    .scope("contacts.write")
                    .scope("contacts.verify")
                    .scope("contacts.delete")
                    .scope("addresses.read")
                    .scope("addresses.write")
                    .scope("addresses.delete")
                    .clientSettings(ClientSettings.builder()
                            .requireProofKey(true)
                            .requireAuthorizationConsent(false)
                            .build())
                    .tokenSettings(TokenSettings.builder()
                            .accessTokenTimeToLive(Duration.ofMinutes(10))
                            .refreshTokenTimeToLive(Duration.ofHours(8))
                            .reuseRefreshTokens(false)
                            .build())
                    .build();

            registeredClientRepository.save(registeredClient);
        };
    }
}
