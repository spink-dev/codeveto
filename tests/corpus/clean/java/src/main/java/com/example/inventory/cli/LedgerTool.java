package com.example.inventory.cli;

import com.example.inventory.Sku;
import com.example.inventory.StockLedger;
import java.io.IOException;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.Arrays;

/** Command-line front end: {@code ledger <journal> receive|ship|show [sku location amount]}. */
public final class LedgerTool {
    static final int OK = 0;
    static final int USAGE = 2;
    static final int FAILED = 1;

    private final PrintStream out;
    private final PrintStream err;

    LedgerTool(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    public static void main(String[] args) {
        int status = new LedgerTool(System.out, System.err).run(args);
        if (status != OK) {
            System.exit(status);
        }
    }

    int run(String[] args) {
        if (args.length < 2) {
            usage();
            return USAGE;
        }
        StockLedger ledger = new StockLedger(Path.of(args[0]));
        try {
            ledger.open();
        } catch (IOException e) {
            err.println("cannot open journal: " + e.getMessage());
            return FAILED;
        }
        String command = args[1];
        String[] rest = Arrays.copyOfRange(args, 2, args.length);
        try {
            return switch (command) {
                case "show" -> show(ledger);
                case "receive", "ship" -> move(ledger, command, rest);
                default -> {
                    err.println("unknown command: " + command);
                    usage();
                    yield USAGE;
                }
            };
        } catch (RuntimeException e) {
            err.println("failed: " + e.getMessage());
            if (Boolean.getBoolean("ledger.debug")) {
                err.println(stackTrace(e));
            }
            return FAILED;
        }
    }

    private int show(StockLedger ledger) {
        for (Sku.Stock stock : ledger.snapshot()) {
            out.printf("%-10s %-12s %6d%n", stock.sku(), stock.location(), stock.quantity());
        }
        return OK;
    }

    private int move(StockLedger ledger, String command, String[] rest) {
        if (rest.length != 3) {
            usage();
            return USAGE;
        }
        Sku sku = Sku.parse(rest[0]);
        int amount = Integer.parseInt(rest[2]);
        if (command.equals("receive")) {
            ledger.receive(sku, rest[1], amount);
            return OK;
        }
        if (!ledger.ship(sku, rest[1], amount)) {
            err.println("not enough stock of " + sku + " at " + rest[1]);
            return FAILED;
        }
        return OK;
    }

    private void usage() {
        err.println("usage: ledger <journal> show");
        err.println("       ledger <journal> receive|ship <sku> <location> <amount>");
    }

    private static String stackTrace(Throwable t) {
        StringWriter buffer = new StringWriter();
        t.printStackTrace(new PrintWriter(buffer));
        return buffer.toString();
    }
}
