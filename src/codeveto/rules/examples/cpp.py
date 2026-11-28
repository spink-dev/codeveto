"""Examples for the cpp pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "cpp/gets": [
        bad(
            "src/prompt.c",
            "#include <stdio.h>\n"
            "\n"
            "int read_name(char *name) {\n"
            '    fputs("name: ", stdout);\n'
            "    return gets(name) != NULL;  // expect\n"
            "}\n",
            note="gets cannot know how large name is; a long line overflows it.",
        ),
        bad(
            "src/repl.cpp",
            "#include <cstdio>\n"
            "\n"
            "void Repl::run() {\n"
            "    char line[256];\n"
            "    while (std::gets(line)) {  // expect\n"
            "        eval(line);\n"
            "    }\n"
            "}\n",
        ),
        good(
            "src/prompt.c",
            "#include <stdio.h>\n"
            "\n"
            "/* Never use gets(name) here: it has no size. */\n"
            "int read_name(char *name, size_t size) {\n"
            "    return fgets(name, (int)size, stdin) != NULL;\n"
            "}\n",
            note="fgets, and gets only in a comment.",
        ),
        good(
            "include/compat/stdio.h",
            "#ifndef COMPAT_STDIO_H\n"
            "#define COMPAT_STDIO_H\n"
            "\n"
            "char *gets(char *s) __attribute__((deprecated));\n"
            "char *fgets(char *s, int n, FILE *stream);\n"
            "\n"
            "#endif\n",
            note="A declaration, as in a system header, is not a call.",
        ),
    ],
    "cpp/memset-swapped-args": [
        bad(
            "src/session.c",
            "void session_reset(struct session *s) {\n"
            "    memset(s, 0, sizeof *s);\n"
            "    memset(s->key, sizeof s->key, 0);  // expect\n"
            "}\n",
            note="Length and value swapped: the key is never cleared.",
        ),
        bad(
            "src/Buffer.cpp",
            "Buffer::Buffer(std::size_t n) : data_(new char[n]), size_(n) {\n"
            "    std::memset(data_, 0xff, 0);  // expect\n"
            "}\n",
        ),
        good(
            "src/session.c",
            "void session_reset(struct session *s) {\n"
            "    memset(s->key, 0, sizeof s->key);\n"
            "    memset(s->pad, ' ', s->pad_len);\n"
            "}\n",
        ),
        good(
            "src/empty.c",
            "void clear_none(char *p) {\n"
            "    /* memset(p, 1, 0) would be a bug */\n"
            "    memset(p, 0, 0);\n"
            "}\n",
            note="A zero value with a zero length is a no-op, not a swap.",
        ),
    ],
    "cpp/format-string": [
        bad(
            "src/log.c",
            "void log_line(const char *msg) {\n    fprintf(stderr, msg);  // expect\n}\n",
            note="A % in msg is read as a conversion.",
        ),
        bad(
            "src/main.c",
            "int main(int argc, char **argv) {\n"
            "    if (argc > 1)\n"
            "        printf(argv[1]);  // expect\n"
            "    return 0;\n"
            "}\n",
        ),
        bad(
            "Sources/Logger.m",
            "- (void)log:(NSString *)message {\n    NSLog(message);  // expect\n}\n",
        ),
        good(
            "src/log.c",
            "void log_line(const char *msg) {\n"
            '    fprintf(stderr, "%s\\n", msg);\n'
            "    fputs(msg, stderr);\n"
            "}\n",
        ),
        good(
            "src/usage.c",
            '#define USAGE "usage: tool [-v] FILE\\n"\n'
            "#define LOG(fmt) printf(fmt)\n"
            "\n"
            "void vlog(const char *fmt, va_list ap) {\n"
            "    vfprintf(stderr, fmt, ap);\n"
            "    printf(USAGE);\n"
            '    printf(_("done\\n"));\n'
            "    fprintf(stderr, fmt, 1);\n"
            "}\n",
            note="A macro, a call, a format with arguments and a macro definition.",
        ),
        good(
            "Sources/Logger.m",
            '- (void)log:(NSString *)message {\n    NSLog(@"%@", message);\n}\n',
        ),
    ],
    "cpp/unsafe-string-function": [
        bad(
            "src/user.c",
            "void set_name(struct user *u, const char *name) {\n"
            "    strcpy(u->name, name);  // expect\n"
            "}\n",
        ),
        bad(
            "src/path.c",
            "void join(char *out, const char *dir, const char *file) {\n"
            '    sprintf(out, "%s/%s", dir, file);  // expect\n'
            "}\n",
        ),
        bad(
            "src/input.c",
            'int read_word(char *word) {\n    return scanf("%s", word);  // expect\n}\n',
            note="%s without a width reads a word of any length.",
        ),
        good(
            "src/user.c",
            "void set_name(struct user *u, const char *name) {\n"
            '    snprintf(u->name, sizeof u->name, "%s", name);\n'
            '    scanf("%31s", u->nick);\n'
            '    sscanf(name, "%*s %d", &u->id);\n'
            "}\n",
            note="Bounded variants, a field width, and %*s that stores nothing.",
        ),
        good(
            "include/fmt/printf.h",
            "template <typename... T>\n"
            "inline auto sprintf(string_view fmt, const T&... args) -> std::string {\n"
            "    return vsprintf(fmt, make_printf_args(args...));\n"
            "}\n",
            note="A namesake with a different arity than the C function.",
        ),
    ],
    "cpp/using-namespace-in-header": [
        bad(
            "include/geometry/point.hpp",
            "#pragma once\n#include <vector>\n\nusing namespace std;  // expect\n\n"
            "struct Point { double x, y; };\n",
            note="Every file that includes point.hpp now has all of std in scope.",
        ),
        bad(
            "include/net/socket.h",
            "#ifndef NET_SOCKET_H\n#define NET_SOCKET_H\n\nnamespace net {\n"
            "using namespace boost::asio;  // expect\n"
            "class Socket;\n}\n\n#endif\n",
            note="A .h header is C by extension; C++ code in it is still checked.",
        ),
        good(
            "include/geometry/point.hpp",
            "#pragma once\n#include <cmath>\n\nstruct Point {\n"
            "    double x, y;\n"
            "    double norm() const {\n"
            "        using namespace std;\n"
            "        return sqrt(x * x + y * y);\n"
            "    }\n"
            "};\n",
            note="Inside a function body the directive stays local.",
        ),
        good(
            "src/main.cpp",
            "#include <iostream>\nusing namespace std;\n\n"
            'int main() {\n    cout << "hi" << endl;\n}\n',
            note="A source file is not included anywhere else.",
        ),
    ],
    "cpp/alloca": [
        bad(
            "src/path.c",
            "int open_rel(const char *dir, const char *name) {\n"
            "    char *buf = alloca(strlen(dir) + strlen(name) + 2);  // expect\n"
            "    return open(buf, O_RDONLY);\n"
            "}\n",
        ),
        bad(
            "src/win32.cpp",
            "void convert(const char *s, size_t n) {\n"
            "    wchar_t *w = static_cast<wchar_t *>(_alloca(n * sizeof(wchar_t)));  // expect\n"
            "}\n",
        ),
        good(
            "src/path.c",
            "int open_rel(const char *dir, const char *name) {\n"
            "    char buf[PATH_MAX];\n"
            '    if (snprintf(buf, sizeof buf, "%s/%s", dir, name) >= (int)sizeof buf)\n'
            "        return -1;\n"
            "    return open(buf, O_RDONLY);\n"
            "}\n",
        ),
        good(
            "include/compat/alloca.h",
            "void *alloca(size_t size);\n",
            note="A declaration is not a call.",
        ),
    ],
}
