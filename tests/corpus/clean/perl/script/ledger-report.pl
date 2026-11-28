#!/usr/bin/env perl
use v5.36;

use FindBin qw($Bin);
use lib "$Bin/../lib";

use Getopt::Long qw(GetOptions);
use Pod::Usage qw(pod2usage);
use Inventory::Ledger;

my %opt = (dir => '/var/lib/inventory', format => 'text', threshold => 5);
GetOptions(\%opt, 'dir=s', 'format=s', 'threshold=i', 'output=s', 'help')
    or pod2usage(2);
pod2usage(1) if $opt{help};
pod2usage("unknown format: $opt{format}") unless $opt{format} =~ /\A(?:text|csv)\z/;

my $ledger = Inventory::Ledger->new(dir => $opt{dir});
my $totals = $ledger->balances;

my $out = \*STDOUT;
if (defined $opt{output}) {
    open($out, '>', $opt{output}) or die "cannot write $opt{output}: $!\n";
}

# Keep a copy of STDERR so warnings still reach the terminal when it is redirected.
open(my $saved_err, '>&', \*STDERR) or die "cannot dup STDERR: $!\n";

my @low = grep { $totals->{$_} <= $opt{threshold} } sort keys %$totals;

if ($opt{format} eq 'csv') {
    say {$out} 'sku,balance,low';
    for my $sku (sort keys %$totals) {
        my $flag = $totals->{$sku} <= $opt{threshold} ? 1 : 0;
        say {$out} join ',', $sku, $totals->{$sku}, $flag;
    }
}
else {
    my $width = 3;
    for my $sku (keys %$totals) {
        $width = length $sku if length $sku > $width;
    }
    printf {$out} "%-*s  %8s\n", $width, 'SKU', 'BALANCE';
    for my $sku (sort keys %$totals) {
        my $mark = $totals->{$sku} <= $opt{threshold} ? '  low' : '';
        printf {$out} "%-*s  %8d%s\n", $width, $sku, $totals->{$sku}, $mark;
    }
    printf {$out} "\n%d SKUs, %d at or below %d\n",
        scalar keys %$totals, scalar @low, $opt{threshold};
}

if (defined $opt{output}) {
    close($out) or die "cannot close $opt{output}: $!\n";
    print {$saved_err} "report written to $opt{output}\n";
}

exit(@low ? 1 : 0);

__END__

=head1 NAME

ledger-report - stock balances from the inventory ledger

=head1 SYNOPSIS

ledger-report [--dir DIR] [--format text|csv] [--threshold N] [--output FILE]

Exits with status 1 when any SKU is at or below the threshold.

=cut
