"""Examples for the go pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "go/defer-in-loop": [
        bad(
            "internal/archive/merge.go",
            "package archive\n"
            "\n"
            'import "os"\n'
            "\n"
            "func Merge(paths []string) error {\n"
            "\tfor _, p := range paths {\n"
            "\t\tf, err := os.Open(p)\n"
            "\t\tif err != nil {\n"
            "\t\t\treturn err\n"
            "\t\t}\n"
            "\t\tdefer f.Close()  // expect\n"
            "\t}\n"
            "\treturn nil\n"
            "}\n",
            note="Every file stays open until Merge returns, not until the iteration ends.",
        ),
        bad(
            "internal/queue/worker.go",
            "package queue\n"
            "\n"
            "func (w *Worker) Run() {\n"
            "outer:\n"
            "\tfor {\n"
            "\t\tselect {\n"
            "\t\tcase job := <-w.jobs:\n"
            "\t\t\tw.mu.Lock()\n"
            "\t\t\tdefer w.mu.Unlock()  // expect\n"
            "\t\t\tw.handle(job)\n"
            "\t\tcase <-w.done:\n"
            "\t\t\tbreak outer\n"
            "\t\t}\n"
            "\t}\n"
            "}\n",
            note="A defer inside select inside a loop still waits for the function to return.",
        ),
        good(
            "internal/archive/merge.go",
            "package archive\n"
            "\n"
            'import "os"\n'
            "\n"
            "func Merge(paths []string) error {\n"
            "\tfor _, p := range paths {\n"
            "\t\tif err := func() error {\n"
            "\t\t\tf, err := os.Open(p)\n"
            "\t\t\tif err != nil {\n"
            "\t\t\t\treturn err\n"
            "\t\t\t}\n"
            "\t\t\tdefer f.Close()\n"
            "\t\t\treturn nil\n"
            "\t\t}(); err != nil {\n"
            "\t\t\treturn err\n"
            "\t\t}\n"
            "\t}\n"
            "\treturn nil\n"
            "}\n",
            note="The usual fix: a function literal per iteration, so the defer runs each time.",
        ),
        good(
            "internal/store/store.go",
            "package store\n"
            "\n"
            "// Close releases the lock; do not defer inside a for loop.\n"
            "func (s *Store) Close() {\n"
            "\ts.mu.Lock()\n"
            "\tdefer s.mu.Unlock()\n"
            '\tmsg := "for { defer x() }"\n'
            "\tfor _, c := range s.conns {\n"
            "\t\tc.Close()\n"
            "\t}\n"
            "\t_ = msg\n"
            "}\n",
            note="A defer before the loop, and the words in a comment or string, are fine.",
        ),
    ],
    "go/panic": [
        bad(
            "pkg/config/config.go",
            "package config\n"
            "\n"
            "func Port(env map[string]string) int {\n"
            '\tv, ok := env["PORT"]\n'
            "\tif !ok {\n"
            '\t\tpanic("PORT not set")  // expect\n'
            "\t}\n"
            "\treturn parse(v)\n"
            "}\n",
        ),
        bad(
            "pkg/cache/cache.go",
            "package cache\n"
            "\n"
            "func (c *Cache) Start() {\n"
            "\tgo func() {\n"
            "\t\tif err := c.loop(); err != nil {\n"
            "\t\t\tpanic(err)  // expect\n"
            "\t\t}\n"
            "\t}()\n"
            "}\n",
            note="A panic in a goroutine of a library crashes the whole program.",
        ),
        good(
            "cmd/server/main.go",
            "package main\n"
            "\n"
            "func main() {\n"
            "\tcfg, err := load()\n"
            "\tif err != nil {\n"
            "\t\tpanic(err)\n"
            "\t}\n"
            "\trun(cfg)\n"
            "}\n",
            note="A program may stop itself: package main is not reported.",
        ),
        good(
            "pkg/route/route.go",
            "package route\n"
            "\n"
            'import "regexp"\n'
            "\n"
            "func MustCompile(pattern string) *Route {\n"
            "\tr, err := Compile(pattern)\n"
            "\tif err != nil {\n"
            "\t\tpanic(err)\n"
            "\t}\n"
            "\treturn r\n"
            "}\n"
            "\n"
            "func init() {\n"
            '\tif regexp.QuoteMeta("a") != "a" {\n'
            '\t\tpanic("broken regexp package")\n'
            "\t}\n"
            "}\n",
            note="Must... functions panic by contract, and init has no caller to return to.",
        ),
    ],
    "go/ignored-error": [
        bad(
            "pkg/report/write.go",
            "package report\n"
            "\n"
            "func Save(path string, data []byte) {\n"
            "\t_ = os.WriteFile(path, data, 0o644)  // expect\n"
            "}\n",
        ),
        bad(
            "pkg/limits/limits.go",
            "package limits\n"
            "\n"
            "func FromEnv() int {\n"
            '\tn, _ := strconv.Atoi(os.Getenv("MAX_CONNS"))  // expect\n'
            "\treturn n\n"
            "}\n",
            note="A malformed value silently becomes 0.",
        ),
        good(
            "pkg/limits/limits.go",
            "package limits\n"
            "\n"
            "func FromEnv(cache *sync.Map, m map[string]int, x any) int {\n"
            '\tv, _ := m["max"]\n'
            "\ts, _ := x.(string)\n"
            '\tif raw, ok := os.LookupEnv("MAX"); ok {\n'
            "\t\t_ = raw\n"
            "\t}\n"
            '\tcached, _ := cache.Load("max")\n'
            '\tbefore, _, _ := strings.Cut(s, "=")\n'
            "\t_, _ = cached, before\n"
            "\treturn v\n"
            "}\n",
            note="Map lookups, type assertions, LookupEnv, sync.Map.Load and strings.Cut "
            "drop a bool, not an error.",
        ),
        good(
            "pkg/limits/limits.go",
            "package limits\n"
            "\n"
            "func FromEnv() (int, error) {\n"
            '\tn, err := strconv.Atoi(os.Getenv("MAX_CONNS"))\n'
            "\tif err != nil {\n"
            "\t\treturn 0, err\n"
            "\t}\n"
            '\t// _ = os.Remove("x") is wrong here\n'
            "\treturn n, nil\n"
            "}\n",
        ),
    ],
    "go/print-debug": [
        bad(
            "pkg/billing/invoice.go",
            "package billing\n"
            "\n"
            "func Total(items []Item) int {\n"
            "\tsum := 0\n"
            "\tfor _, it := range items {\n"
            '\t\tfmt.Printf("item %+v\\n", it)  // expect\n'
            "\t\tsum += it.Price\n"
            "\t}\n"
            "\treturn sum\n"
            "}\n",
        ),
        bad(
            "pkg/billing/tax.go",
            "package billing\n"
            "\n"
            "func Tax(total int) int {\n"
            '\tprintln("tax for", total)  // expect\n'
            "\treturn total / 5\n"
            "}\n",
            note="The println builtin writes to stderr and is meant for debugging only.",
        ),
        good(
            "cmd/report/main.go",
            "package main\n"
            "\n"
            "func main() {\n"
            '\tfmt.Println("report written")\n'
            "}\n",
            note="Printing is a program's output in package main.",
        ),
        good(
            "pkg/billing/render.go",
            "package billing\n"
            "\n"
            "func Render(w io.Writer, total int) error {\n"
            '\t_, err := fmt.Fprintf(w, "total: %d\\n", total)\n'
            '\tlog.Printf("rendered %d", total)\n'
            "\treturn err\n"
            "}\n",
            note="Writing to a chosen writer or a logger is not a debug print.",
        ),
    ],
}
