package com.example.inventory;

import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * A stock-keeping unit such as {@code "ABC-1234"}.
 *
 * <p>Compare with {@link #equals(Object)}, never with {@code ==}: {@code sku == "ABC-1234"}
 * compares references.
 */
public final class Sku implements Comparable<Sku> {
    private static final Pattern FORMAT = Pattern.compile("[A-Z]{3}-\\d{4}");

    private final String prefix;
    private final int number;

    private Sku(String prefix, int number) {
        this.prefix = prefix;
        this.number = number;
    }

    /** Parses {@code "abc-0042"} or {@code "ABC-0042"}. */
    public static Sku parse(String text) {
        Objects.requireNonNull(text, "text");
        String normalized = text.strip().toUpperCase(Locale.ROOT);
        if (!FORMAT.matcher(normalized).matches()) {
            throw new IllegalArgumentException("not a SKU: " + text);
        }
        return new Sku(normalized.substring(0, 3), Integer.parseInt(normalized.substring(4)));
    }

    /** Returns the SKU, or {@code null} when the text is blank or malformed. */
    public static Sku tryParse(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        try {
            return parse(text);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    public String prefix() {
        return prefix;
    }

    public int number() {
        return number;
    }

    public boolean isPromotional() {
        return "PRM".equals(prefix) || prefix.charAt(0) == 'X';
    }

    @Override
    public int compareTo(Sku other) {
        int byPrefix = prefix.compareTo(other.prefix);
        return byPrefix != 0 ? byPrefix : Integer.compare(number, other.number);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof Sku other)) {
            return false;
        }
        return number == other.number && prefix.equals(other.prefix);
    }

    @Override
    public int hashCode() {
        return Objects.hash(prefix, number);
    }

    @Override
    public String toString() {
        return String.format(Locale.ROOT, "%s-%04d", prefix, number);
    }

    /** A quantity of one SKU at one location. */
    public record Stock(Sku sku, String location, int quantity) {
        public Stock {
            Objects.requireNonNull(sku, "sku");
            if (quantity < 0) {
                throw new IllegalArgumentException("negative stock for " + sku);
            }
        }

        public boolean isEmpty() {
            return quantity == 0;
        }

        public Stock withQuantity(int newQuantity) {
            return new Stock(sku, location, newQuantity);
        }
    }
}
