"""Examples for the java pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "java/string-reference-equality": [
        bad(
            "src/main/java/com/example/auth/RoleCheck.java",
            "package com.example.auth;\n"
            "\n"
            "final class RoleCheck {\n"
            "    static boolean isAdmin(String role) {\n"
            '        return role == "admin";  // expect\n'
            "    }\n"
            "}\n",
            note="Works for a literal role and fails for one read from a request or database.",
        ),
        bad(
            "src/main/java/com/example/cli/Args.java",
            "package com.example.cli;\n"
            "\n"
            "final class Args {\n"
            "    static boolean verbose(String[] args) {\n"
            '        return args.length > 0 && "-v" != args[0] ? false : args.length > 0;  // expect\n'
            "    }\n"
            "}\n",
            note="The literal on the left is the same identity comparison.",
        ),
        good(
            "src/main/java/com/example/auth/RoleCheck.java",
            "package com.example.auth;\n"
            "\n"
            "import java.util.Objects;\n"
            "\n"
            "final class RoleCheck {\n"
            "    static boolean isAdmin(String role) {\n"
            '        return "admin".equals(role) || Objects.equals(role, "root");\n'
            "    }\n"
            "}\n",
            note="Content comparison.",
        ),
        good(
            "src/main/java/com/example/text/Quotes.java",
            "package com.example.text;\n"
            "\n"
            "final class Quotes {\n"
            '    // Never write: if (s == "x")\n'
            '    static final String HINT = "compare with == \\"x\\" is wrong";\n'
            "\n"
            "    static boolean isQuote(char c) {\n"
            "        return c == '\"' || c == '\\'';\n"
            "    }\n"
            "\n"
            "    static boolean isMissing(String s) {\n"
            "        return s == null;\n"
            "    }\n"
            "}\n",
            note="Mentions in comments and strings, char literals and a null check.",
        ),
    ],
    "java/empty-catch": [
        bad(
            "src/main/java/com/example/io/Config.java",
            "package com.example.io;\n"
            "\n"
            "import java.io.IOException;\n"
            "import java.nio.file.Files;\n"
            "import java.nio.file.Path;\n"
            "import java.util.Properties;\n"
            "\n"
            "final class Config {\n"
            "    static Properties load(Path path) {\n"
            "        Properties props = new Properties();\n"
            "        try (var in = Files.newInputStream(path)) {\n"
            "            props.load(in);\n"
            "        } catch (IOException e) {  // expect\n"
            "        }\n"
            "        return props;\n"
            "    }\n"
            "}\n",
            note="A missing or unreadable file silently becomes an empty configuration.",
        ),
        bad(
            "src/main/java/com/example/jobs/Worker.java",
            "package com.example.jobs;\n"
            "\n"
            "final class Worker {\n"
            "    void run(Runnable task) {\n"
            "        try { task.run(); } catch (RuntimeException | Error e) {}  // expect\n"
            "    }\n"
            "}\n",
        ),
        good(
            "src/main/java/com/example/io/Closer.java",
            "package com.example.io;\n"
            "\n"
            "import java.io.Closeable;\n"
            "import java.io.IOException;\n"
            "\n"
            "final class Closer {\n"
            "    static void closeQuietly(Closeable c) {\n"
            "        try {\n"
            "            c.close();\n"
            "        } catch (IOException ignored) {\n"
            "        }\n"
            "    }\n"
            "\n"
            "    static int parse(String s, int fallback) {\n"
            "        try {\n"
            "            return Integer.parseInt(s);\n"
            "        } catch (NumberFormatException e) {\n"
            "            // not a number: use the fallback\n"
            "        }\n"
            "        return fallback;\n"
            "    }\n"
            "}\n",
            note="A parameter named ignored, or a comment, records the decision.",
        ),
        good(
            "src/test/java/com/example/io/ConfigTest.java",
            "package com.example.io;\n"
            "\n"
            "import static org.junit.jupiter.api.Assertions.fail;\n"
            "\n"
            "class ConfigTest {\n"
            "    void rejectsNull() {\n"
            "        try {\n"
            "            Config.load(null);\n"
            '            fail("expected an exception");\n'
            "        } catch (NullPointerException e) {}\n"
            "    }\n"
            "}\n",
            note="Test files are not reported.",
        ),
    ],
    "java/equals-without-hashcode": [
        bad(
            "src/main/java/com/example/model/Money.java",
            "package com.example.model;\n"
            "\n"
            "import java.math.BigDecimal;\n"
            "\n"
            "public final class Money {  // expect\n"
            "    private final BigDecimal amount;\n"
            "    private final String currency;\n"
            "\n"
            "    public Money(BigDecimal amount, String currency) {\n"
            "        this.amount = amount;\n"
            "        this.currency = currency;\n"
            "    }\n"
            "\n"
            "    @Override\n"
            "    public boolean equals(Object o) {\n"
            "        return o instanceof Money m && amount.equals(m.amount) && currency.equals(m.currency);\n"
            "    }\n"
            "}\n",
            note="Two equal Money values land in different HashMap buckets.",
        ),
        bad(
            "src/main/java/com/example/model/Order.java",
            "package com.example.model;\n"
            "\n"
            "public final class Order {\n"
            "    private final long id;\n"
            "\n"
            "    public Order(long id) {\n"
            "        this.id = id;\n"
            "    }\n"
            "\n"
            "    @Override\n"
            "    public boolean equals(Object o) {\n"
            "        return o instanceof Order other && id == other.id;\n"
            "    }\n"
            "\n"
            "    @Override\n"
            "    public int hashCode() {\n"
            "        return Long.hashCode(id);\n"
            "    }\n"
            "\n"
            "    public static final class Line {  // expect\n"
            "        private final String sku;\n"
            "\n"
            "        public Line(String sku) {\n"
            "            this.sku = sku;\n"
            "        }\n"
            "\n"
            "        @Override\n"
            "        public boolean equals(@Nullable Object o) {\n"
            "            return o instanceof Line l && sku.equals(l.sku);\n"
            "        }\n"
            "    }\n"
            "}\n",
            note="The nested class needs its own hashCode; the outer one does not count.",
        ),
        good(
            "src/main/java/com/example/model/Money.java",
            "package com.example.model;\n"
            "\n"
            "import java.math.BigDecimal;\n"
            "import java.util.Objects;\n"
            "\n"
            "public final class Money {\n"
            "    private final BigDecimal amount;\n"
            "    private final String currency;\n"
            "\n"
            "    public Money(BigDecimal amount, String currency) {\n"
            "        this.amount = amount;\n"
            "        this.currency = currency;\n"
            "    }\n"
            "\n"
            "    @Override\n"
            "    public boolean equals(Object o) {\n"
            "        return o instanceof Money m && amount.equals(m.amount) && currency.equals(m.currency);\n"
            "    }\n"
            "\n"
            "    @Override\n"
            "    public int hashCode() {\n"
            "        return Objects.hash(amount, currency);\n"
            "    }\n"
            "}\n",
        ),
        good(
            "src/main/java/com/example/model/Shape.java",
            "package com.example.model;\n"
            "\n"
            "public interface Shape {\n"
            "    double area();\n"
            "\n"
            "    /** Shapes compare by area. */\n"
            "    @Override\n"
            "    boolean equals(Object other);\n"
            "\n"
            "    default boolean sameSize(Shape other) {\n"
            "        return Double.compare(area(), other.area()) == 0;\n"
            "    }\n"
            "}\n",
            note="An abstract equals declaration has no body to pair.",
        ),
    ],
    "java/print-stack-trace": [
        bad(
            "src/main/java/com/example/web/Handler.java",
            "package com.example.web;\n"
            "\n"
            "final class Handler {\n"
            "    void handle(Request r) {\n"
            "        try {\n"
            "            r.process();\n"
            "        } catch (Exception e) {\n"
            "            e.printStackTrace();  // expect\n"
            "        }\n"
            "    }\n"
            "}\n",
        ),
        bad(
            "src/main/java/com/example/web/Startup.java",
            "package com.example.web;\n"
            "\n"
            "final class Startup {\n"
            "    void start() {\n"
            "        new Thread(() -> {\n"
            "            try { warmUp(); } catch (InterruptedException ex) { ex.printStackTrace(); }  // expect\n"
            "        }).start();\n"
            "    }\n"
            "}\n",
        ),
        good(
            "src/main/java/com/example/web/Handler.java",
            "package com.example.web;\n"
            "\n"
            "import java.io.PrintWriter;\n"
            "import java.util.logging.Level;\n"
            "import java.util.logging.Logger;\n"
            "\n"
            "final class Handler {\n"
            "    private static final Logger LOG = Logger.getLogger(Handler.class.getName());\n"
            "\n"
            "    void handle(Request r, PrintWriter debug) {\n"
            "        try {\n"
            "            r.process();\n"
            "        } catch (Exception e) {\n"
            '            LOG.log(Level.WARNING, "request failed", e);\n'
            "            e.printStackTrace(debug);\n"
            "        }\n"
            "    }\n"
            "}\n",
            note="Logged, and a trace to a chosen writer.",
        ),
        good(
            "src/test/java/com/example/web/HandlerTest.java",
            "package com.example.web;\n"
            "\n"
            "class HandlerTest {\n"
            "    void debugFailure(Exception e) {\n"
            "        e.printStackTrace();\n"
            "    }\n"
            "}\n",
            note="Test files are not reported.",
        ),
    ],
    "java/system-exit": [
        bad(
            "src/main/java/com/example/config/Settings.java",
            "package com.example.config;\n"
            "\n"
            "final class Settings {\n"
            "    static Settings load(String path) {\n"
            "        if (path == null) {\n"
            '            System.err.println("no settings file");\n'
            "            System.exit(1);  // expect\n"
            "        }\n"
            "        return new Settings();\n"
            "    }\n"
            "}\n",
            note="A library call that kills the JVM instead of throwing.",
        ),
        bad(
            "src/main/java/com/example/server/Shutdown.java",
            "package com.example.server;\n"
            "\n"
            "final class Shutdown {\n"
            "    void abort() {\n"
            "        Runtime.getRuntime().halt(2);  // expect\n"
            "    }\n"
            "}\n",
        ),
        good(
            "src/main/java/com/example/cli/Main.java",
            "package com.example.cli;\n"
            "\n"
            "public final class Main {\n"
            "    public static void main(String[] args) {\n"
            "        int status = new Main().run(args);\n"
            "        if (status != 0) {\n"
            "            System.exit(status);\n"
            "        }\n"
            "    }\n"
            "\n"
            "    int run(String[] args) {\n"
            "        return args.length == 0 ? 2 : 0;\n"
            "    }\n"
            "}\n",
            note="The entry point decides the exit status.",
        ),
        good(
            "src/main/java/com/example/cli/Usage.java",
            "package com.example.cli;\n"
            "\n"
            "final class Usage {\n"
            '    static final String TEXT = "Exits via System.exit(2) on bad arguments";\n'
            "\n"
            "    // Do not call System.exit(1) here; main does.\n"
            "    static int fail() {\n"
            "        return 2;\n"
            "    }\n"
            "}\n",
            note="Mentions in a string and a comment.",
        ),
    ],
}
