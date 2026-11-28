package com.example.orders;

import java.math.BigDecimal;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import javax.sql.DataSource;

/** Reads orders through parameterised queries. */
public final class OrderService {
    private static final String BY_CUSTOMER = """
            SELECT id, total
              FROM orders
             WHERE customer_id = ?
             ORDER BY created_at DESC
            """;

    private final DataSource dataSource;

    public OrderService(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    public record Order(long id, BigDecimal total) {}

    public List<Order> ordersFor(long customerId) throws SQLException {
        List<Order> orders = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
                PreparedStatement statement = connection.prepareStatement(BY_CUSTOMER)) {
            statement.setLong(1, customerId);
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    orders.add(new Order(rows.getLong("id"), rows.getBigDecimal("total")));
                }
            }
        }
        return orders;
    }

    public BigDecimal lifetimeValue(long customerId) throws SQLException {
        return ordersFor(customerId).stream()
                .map(Order::total)
                .reduce(BigDecimal.ZERO, BigDecimal::add);
    }
}
