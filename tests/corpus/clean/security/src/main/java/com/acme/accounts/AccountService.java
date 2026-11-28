package com.acme.accounts;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Base64;
import java.util.List;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;

/** Account operations: bound SQL parameters, no shell, CSPRNG tokens. */
public final class AccountService {
    private static final String TABLE = "accounts";
    private final SecureRandom random = new SecureRandom();

    public String email(Connection connection, long id) throws SQLException {
        String query = "SELECT email FROM " + TABLE + " WHERE id = ?";
        try (PreparedStatement statement = connection.prepareStatement(query)) {
            statement.setLong(1, id);
            try (ResultSet rows = statement.executeQuery()) {
                return rows.next() ? rows.getString(1) : null;
            }
        }
    }

    public Process archive(Path dir) throws IOException {
        return new ProcessBuilder(List.of("tar", "czf", "/srv/backups/accounts.tgz", dir.toString()))
                .inheritIO()
                .start();
    }

    public String resetToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public byte[] digest(byte[] payload) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(payload);
    }

    public void remember(HttpServletResponse response, String value) {
        Cookie cookie = new Cookie("remember", value);
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        response.addCookie(cookie);
    }

    public Path scratch() throws IOException {
        return Files.createTempFile("accounts-", ".csv");
    }
}
