"""Examples for the perl pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "perl/two-arg-open": [
        bad(
            "lib/Report/Writer.pm",
            "package Report::Writer;\n"
            "use strict;\n"
            "use warnings;\n"
            "\n"
            "sub save {\n"
            "    my ($self, $path, $body) = @_;\n"
            '    open(OUT, ">$path") or die "cannot write $path: $!";  # expect\n'
            "    print OUT $body;\n"
            "    close(OUT);\n"
            "}\n"
            "\n"
            "1;\n",
            note='A path ending in "|" runs a command; one starting with ">" appends.',
        ),
        bad(
            "bin/show-log.pl",
            "#!/usr/bin/perl\n"
            "use strict;\n"
            "use warnings;\n"
            "\n"
            "my $file = shift @ARGV;\n"
            "open my $fh, $file or die \"open $file: $!\";  # expect\n"
            "print while <$fh>;\n",
            note="The whole argument is the mode and the path: rm -rf / | works as a file name.",
        ),
        good(
            "lib/Report/Writer.pm",
            "package Report::Writer;\n"
            "use strict;\n"
            "use warnings;\n"
            "\n"
            "sub save {\n"
            "    my ($self, $path, $body) = @_;\n"
            "    open(my $out, '>', $path) or die \"cannot write $path: $!\";\n"
            "    print {$out} $body;\n"
            "    close($out) or die \"close: $!\";\n"
            "}\n"
            "\n"
            "1;\n",
            note="Three-argument open keeps the mode apart from the path.",
        ),
        good(
            "bin/quiet.pl",
            "#!/usr/bin/perl\n"
            "use strict;\n"
            "use warnings;\n"
            "\n"
            "# open(OUT, \">$path\") was the old way\n"
            'open(my $saved, ">&STDOUT") or die "dup: $!";\n'
            "my $pid = open(my $kid, '-|') // die \"fork: $!\";\n"
            "$self->open($path);\n",
            note="Constant dup and fork modes, a comment and a method named open.",
        ),
    ],
    "perl/no-strict": [
        bad(
            "lib/Shop/Cart.pm",
            "package Shop::Cart;  # expect\n"
            "use warnings;\n"
            "\n"
            "sub new {\n"
            "    my ($class, %args) = @_;\n"
            "    return bless { items => [], %args }, $class;\n"
            "}\n"
            "\n"
            "1;\n",
            note="A new module without use strict: a misspelt variable becomes a global.",
        ),
        bad(
            "script/cleanup.pl",
            "#!/usr/bin/perl  # expect\n"
            "# use strict;\n"
            "$dir = shift;\n"
            "opendir(D, $dir) || die;\n"
            "unlink grep { -M \"$dir/$_\" > 30 } readdir(D);\n",
            note="Commented out pragmas do not count.",
        ),
        good(
            "lib/Shop/Cart.pm",
            "package Shop::Cart;\n"
            "use v5.36;\n"
            "\n"
            "sub new ($class, %args) {\n"
            "    return bless { items => [], %args }, $class;\n"
            "}\n"
            "\n"
            "1;\n",
            note="use v5.12 and later enable strict.",
        ),
        good(
            "lib/Shop/Order.pm",
            "package Shop::Order;\n"
            "use Moo;\n"
            "\n"
            "has id    => (is => 'ro', required => 1);\n"
            "has lines => (is => 'ro', default => sub { [] });\n"
            "\n"
            "1;\n",
            note="Moo, Moose, Mojo::Base and similar modules enable strict for the caller.",
        ),
        good(
            "lib/Shop/Legacy.pm",
            "package Shop::Legacy;\n"
            "\n"
            "sub total { return 0 }\n"
            "\n"
            "1;\n",
            old="package Shop::Legacy;\n\nsub total { 0 }\n\n1;\n",
            note="Only new files are reported.",
        ),
    ],
}
