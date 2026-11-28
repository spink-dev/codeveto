package Inventory::Ledger;

use strict;
use warnings;

use Carp qw(croak);
use Fcntl qw(:flock);
use File::Spec;
use POSIX qw(strftime);

our $VERSION = '1.04';

=head1 NAME

Inventory::Ledger - append-only stock movements in a tab-separated file

=head1 SYNOPSIS

    my $ledger = Inventory::Ledger->new(dir => '/var/lib/inventory');
    $ledger->record(sku => 'A100', delta => -2, reason => 'order 991');

Never use two-argument open(FH, ">$file") here: the path comes from
configuration and must not be able to choose the mode.

=cut

sub new {
    my ($class, %args) = @_;
    my $dir = $args{dir} or croak 'dir is required';
    croak "not a directory: $dir" unless -d $dir;
    my $self = {
        dir  => $dir,
        file => File::Spec->catfile($dir, $args{name} // 'ledger.tsv'),
    };
    return bless $self, $class;
}

sub path { $_[0]{file} }

sub _validate {
    my (%entry) = @_;
    croak 'sku is required' unless defined $entry{sku} && length $entry{sku};
    croak "invalid sku: $entry{sku}" unless $entry{sku} =~ /\A[A-Z0-9]{3,32}\z/;
    croak 'delta must be a non-zero integer'
        unless defined $entry{delta} && $entry{delta} =~ /\A-?[1-9][0-9]{0,8}\z/;
    my $reason = $entry{reason} // '';
    $reason =~ s/[\t\r\n]+/ /g;
    return ($entry{sku}, $entry{delta}, $reason);
}

sub record {
    my ($self, %entry) = @_;
    my ($sku, $delta, $reason) = _validate(%entry);
    my $stamp = strftime('%Y-%m-%dT%H:%M:%SZ', gmtime);

    open(my $fh, '>>', $self->{file}) or croak "cannot append to $self->{file}: $!";
    flock($fh, LOCK_EX) or croak "cannot lock $self->{file}: $!";
    print {$fh} join("\t", $stamp, $sku, $delta, $reason), "\n"
        or croak "cannot write $self->{file}: $!";
    close($fh) or croak "cannot close $self->{file}: $!";
    return 1;
}

sub entries {
    my ($self, %filter) = @_;
    return () unless -e $self->{file};

    open(my $fh, '<', $self->{file}) or croak "cannot read $self->{file}: $!";
    flock($fh, LOCK_SH) or croak "cannot lock $self->{file}: $!";
    my @rows;
    while (my $line = <$fh>) {
        chomp $line;
        next if $line =~ /\A\s*(?:#|\z)/;
        my ($stamp, $sku, $delta, $reason) = split /\t/, $line, 4;
        next if defined $filter{sku} && $filter{sku} ne $sku;
        push @rows, { stamp => $stamp, sku => $sku, delta => $delta, reason => $reason };
    }
    close($fh);
    return @rows;
}

sub balance {
    my ($self, $sku) = @_;
    my $total = 0;
    $total += $_->{delta} for $self->entries(sku => $sku);
    return $total;
}

sub balances {
    my ($self) = @_;
    my %total;
    $total{ $_->{sku} } += $_->{delta} for $self->entries;
    return \%total;
}

sub export_csv {
    my ($self, $target) = @_;
    my $totals = $self->balances;
    open(my $out, '>:encoding(UTF-8)', $target) or croak "cannot write $target: $!";
    print {$out} "sku,balance\n";
    for my $sku (sort keys %$totals) {
        printf {$out} "%s,%d\n", $sku, $totals->{$sku};
    }
    close($out) or croak "cannot close $target: $!";
    return scalar keys %$totals;
}

1;

__END__

=head1 FILE FORMAT

One movement per line: timestamp, SKU, signed delta and a free-text reason,
separated by tabs. Lines starting with # are comments.

=cut
