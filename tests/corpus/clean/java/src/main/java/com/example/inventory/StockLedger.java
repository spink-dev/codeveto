package com.example.inventory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.logging.Level;
import java.util.logging.Logger;

/** Keeps the stock per SKU and location, and appends every movement to a journal file. */
public final class StockLedger {
    private static final Logger LOG = Logger.getLogger(StockLedger.class.getName());
    private static final String HEADER = """
            # stock journal v1
            # sku;location;delta
            """;

    private final Map<Key, Integer> stock = new HashMap<>();
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final Path journal;

    public StockLedger(Path journal) {
        this.journal = journal;
    }

    public void open() throws IOException {
        if (Files.notExists(journal)) {
            Files.writeString(journal, HEADER, StandardCharsets.UTF_8);
            return;
        }
        for (String line : Files.readAllLines(journal, StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split(";", -1);
            if (parts.length != 3) {
                LOG.warning(() -> "skipping malformed journal line: " + line);
                continue;
            }
            Sku sku = Sku.tryParse(parts[0]);
            if (sku == null) {
                LOG.warning(() -> "skipping unknown SKU: " + parts[0]);
                continue;
            }
            apply(new Key(sku, parts[1]), Integer.parseInt(parts[2]));
        }
    }

    public int quantity(Sku sku, String location) {
        lock.readLock().lock();
        try {
            return stock.getOrDefault(new Key(sku, location), 0);
        } finally {
            lock.readLock().unlock();
        }
    }

    public void receive(Sku sku, String location, int amount) {
        move(sku, location, amount);
    }

    public boolean ship(Sku sku, String location, int amount) {
        lock.writeLock().lock();
        try {
            int available = stock.getOrDefault(new Key(sku, location), 0);
            if (available < amount) {
                return false;
            }
            move(sku, location, -amount);
            return true;
        } finally {
            lock.writeLock().unlock();
        }
    }

    public Optional<String> busiestLocation(Sku sku) {
        lock.readLock().lock();
        try {
            return stock.entrySet().stream()
                    .filter(e -> e.getKey().sku().equals(sku))
                    .max(Map.Entry.comparingByValue())
                    .map(e -> e.getKey().location());
        } finally {
            lock.readLock().unlock();
        }
    }

    public List<Sku.Stock> snapshot() {
        lock.readLock().lock();
        try {
            List<Sku.Stock> out = new ArrayList<>(stock.size());
            stock.forEach((key, qty) -> out.add(new Sku.Stock(key.sku(), key.location(), qty)));
            out.sort((a, b) -> a.sku().compareTo(b.sku()));
            return Collections.unmodifiableList(out);
        } finally {
            lock.readLock().unlock();
        }
    }

    private void move(Sku sku, String location, int delta) {
        lock.writeLock().lock();
        try {
            apply(new Key(sku, location), delta);
            String entry = sku + ";" + location + ";" + delta + System.lineSeparator();
            Files.writeString(journal, entry, StandardCharsets.UTF_8,
                    java.nio.file.StandardOpenOption.APPEND);
        } catch (IOException e) {
            LOG.log(Level.SEVERE, "journal write failed", e);
            throw new UncheckedIOException(e);
        } finally {
            lock.writeLock().unlock();
        }
    }

    private void apply(Key key, int delta) {
        stock.merge(key, delta, Integer::sum);
        if (stock.get(key) == 0) {
            stock.remove(key);
        }
    }

    private record Key(Sku sku, String location) {}
}
