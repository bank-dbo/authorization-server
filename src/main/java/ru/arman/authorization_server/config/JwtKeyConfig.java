package ru.arman.authorization_server.config;

import com.nimbusds.jose.jwk.JWKSet;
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
import java.util.Base64;

@Configuration
public class JwtKeyConfig {

    private static final int MIN_RSA_KEY_SIZE = 2048;

    @Bean
    public JWKSource<SecurityContext> jwkSource(
            @Value("${app.security.keys.private-path}") String privateKeyPath,
            @Value("${app.security.keys.public-path}") String publicKeyPath
    ) throws Exception {

        String privatePem = Files.readString(Path.of(privateKeyPath));
        String publicPem = Files.readString(Path.of(publicKeyPath));

        String privateKeyContent = privatePem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");

        String publicKeyContent = publicPem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");

        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        RSAPrivateKey privateKey = (RSAPrivateKey) keyFactory.generatePrivate(
                new PKCS8EncodedKeySpec(
                        Base64.getDecoder().decode(privateKeyContent)
                )
        );

        RSAPublicKey publicKey = (RSAPublicKey) keyFactory.generatePublic(
                new X509EncodedKeySpec(
                        Base64.getDecoder().decode(publicKeyContent)
                )
        );

        validateKeyPair(privateKey, publicKey);

        String keyId = new RSAKey.Builder(publicKey)
                .build()
                .computeThumbprint()
                .toString();

        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(keyId)
                .build();

        JWKSet jwkSet = new JWKSet(rsaKey);

        return (selector, securityContext) -> selector.select(jwkSet);
    }

    private void validateKeyPair(
            RSAPrivateKey privateKey,
            RSAPublicKey publicKey
    ) {
        int keySize = publicKey.getModulus().bitLength();

        if (keySize < MIN_RSA_KEY_SIZE) {
            throw new IllegalStateException(
                    "RSA key size must be at least "
                            + MIN_RSA_KEY_SIZE
                            + " bits, but was "
                            + keySize
            );
        }

        if (!privateKey.getModulus().equals(publicKey.getModulus())) {
            throw new IllegalStateException(
                    "RSA private and public keys do not belong to the same key pair"
            );
        }
    }
}