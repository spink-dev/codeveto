package com.example.inventory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SkuTest {
    @Test
    void parsesAndNormalizes() {
        Sku sku = Sku.parse(" abc-0042 ");
        assertEquals("ABC", sku.prefix());
        assertEquals(42, sku.number());
        assertEquals("ABC-0042", sku.toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "ABC", "AB-1234", "ABCD-1234", "ABC-12345"})
    void rejectsMalformed(String text) {
        assertThrows(IllegalArgumentException.class, () -> Sku.parse(text));
        assertNull(Sku.tryParse(text));
    }

    @Test
    void equalSkusShareAHashBucket() {
        Set<Sku> set = new HashSet<>();
        set.add(Sku.parse("ABC-0001"));
        assertTrue(set.contains(Sku.parse("abc-0001")));
        assertNotEquals(Sku.parse("ABC-0001"), Sku.parse("ABC-0002"));
    }

    @Test
    void stockRejectsNegativeQuantities() {
        Sku sku = Sku.parse("XYZ-0009");
        try {
            new Sku.Stock(sku, "A1", -1);
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("negative stock accepted");
    }
}
