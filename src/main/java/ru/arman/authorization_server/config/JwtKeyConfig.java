package ru.arman.authorization_server.config;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Configuration
public class JwtKeyConfig {

    private static final int MIN_RSA_KEY_SIZE = 2048;

    @Bean
    public JWKSource<SecurityContext> jwkSource(
            @Value("${app.security.keys.private-path}") String privateKeyPath,
            @Value("${app.security.keys.public-paths}") String publicKeyPaths
    ) throws Exception {

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        RSAPrivateKey privateKey = loadPrivateKey(
                keyFactory,
                privateKeyPath
        );

        List<JWK> jwks = new ArrayList<>();
        Set<String> keyIds = new HashSet<>();

        boolean activePublicKeyFound = false;

        for (String path : publicKeyPaths.split(",")) {
            String trimmedPath = path.trim();

            if (trimmedPath.isBlank()) {
                continue;
            }

            RSAPublicKey publicKey = loadPublicKey(
                    keyFactory,
                    trimmedPath
            );

            validateKeySize(publicKey);

            boolean active = privateKey.getModulus()
                    .equals(publicKey.getModulus());

            if (active) {
                if (activePublicKeyFound) {
                    throw new IllegalStateException(
                            "Multiple public keys match the active private key"
                    );
                }

                activePublicKeyFound = true;
            }

            RSAKey.Builder builder = new RSAKey.Builder(publicKey)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.RS256)
                    .keyID(
                            new RSAKey.Builder(publicKey)
                                    .build()
                                    .computeThumbprint()
                                    .toString()
                    );

            if (active) {
                builder.privateKey(privateKey);
            }

            RSAKey rsaKey = builder.build();

            if (!keyIds.add(rsaKey.getKeyID())) {
                throw new IllegalStateException(
                        "Duplicate public key found: " + trimmedPath
                );
            }

            jwks.add(rsaKey);
        }

        if (!activePublicKeyFound) {
            throw new IllegalStateException(
                    "Active public key was not found in public-key paths"
            );
        }

        JWKSet jwkSet = new JWKSet(jwks);

        return (selector, securityContext) ->
                selector.select(jwkSet);
    }

    private RSAPrivateKey loadPrivateKey(
            KeyFactory keyFactory,
            String path
    ) throws Exception {

        String pem = Files.readString(Path.of(path));

        String content = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");

        return (RSAPrivateKey) keyFactory.generatePrivate(
                new PKCS8EncodedKeySpec(
                        Base64.getDecoder().decode(content)
                )
        );
    }

    private RSAPublicKey loadPublicKey(
            KeyFactory keyFactory,
            String path
    ) throws Exception {

        String pem = Files.readString(Path.of(path));

        String content = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");

        return (RSAPublicKey) keyFactory.generatePublic(
                new X509EncodedKeySpec(
                        Base64.getDecoder().decode(content)
                )
        );
    }

    private void validateKeySize(RSAPublicKey publicKey) {
        int keySize = publicKey.getModulus().bitLength();

        if (keySize < MIN_RSA_KEY_SIZE) {
            throw new IllegalStateException(
                    "RSA key size must be at least "
                            + MIN_RSA_KEY_SIZE
                            + " bits, but was "
                            + keySize
            );
        }
    }
}