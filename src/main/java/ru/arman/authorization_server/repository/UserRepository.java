
package ru.arman.authorization_server.repository;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public class UserRepository {

    private final JdbcTemplate jdbcTemplate;

    public UserRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Optional<UserAccount> findByUsername(String username) {
        String sql = """
                SELECT
                    u.id,
                    u.username,
                    u.customer_id,
                    u.enabled,
                    u.account_non_expired,
                    u.account_non_locked,
                    u.credentials_non_expired,
                    uc.password_hash
                FROM users u
                JOIN user_credentials uc ON uc.user_id = u.id
                WHERE u.username = ?
                """;

        return jdbcTemplate.query(
                sql,
                (rs, rowNum) -> new UserAccount(
                        rs.getObject("id", UUID.class),
                        rs.getString("username"),
                        rs.getObject("customer_id", UUID.class),
                        rs.getBoolean("enabled"),
                        rs.getBoolean("account_non_expired"),
                        rs.getBoolean("account_non_locked"),
                        rs.getBoolean("credentials_non_expired"),
                        rs.getString("password_hash")
                ),
                username
        ).stream().findFirst();
    }

    public void insertUser(
            UUID id,
            String username,
            UUID customerId
    ) {
        String sql = """
            INSERT INTO users (
                id,
                username,
                customer_id
            )
            VALUES (?, ?, ?)
            """;

        jdbcTemplate.update(sql, id, username, customerId);
    }

    public void insertCredentials(
            UUID userId,
            String passwordHash
    ) {
        String sql = """
            INSERT INTO user_credentials (
                user_id,
                password_hash
            )
            VALUES (?, ?)
            """;

        jdbcTemplate.update(sql, userId, passwordHash);
    }

    public record UserAccount(
            UUID id,
            String username,
            UUID customerId,
            boolean enabled,
            boolean accountNonExpired,
            boolean accountNonLocked,
            boolean credentialsNonExpired,
            String passwordHash
    ) {
    }
}