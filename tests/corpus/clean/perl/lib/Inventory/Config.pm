package Inventory::Config;
use Moo;
use Types::Standard qw(ArrayRef Int Str);

use JSON::PP ();
use Path::Tiny qw(path);

# Moo turns on strict and warnings for this package.

has ledger_dir => (is => 'ro', isa => Str, required => 1);
has threshold  => (is => 'ro', isa => Int, default => 5);
has api_tokens => (is => 'ro', isa => ArrayRef [Str], default => sub { [] });
has secrets    => (is => 'ro', isa => ArrayRef [Str], required => 1);

sub load {
    my ($class, $file) = @_;
    my $text = path($file)->slurp_utf8;
    my $data = JSON::PP->new->relaxed->decode($text);
    for my $key (qw(api_tokens secrets)) {
        next unless exists $data->{$key};
        die "$key must be a list in $file\n" unless ref $data->{$key} eq 'ARRAY';
    }
    if (my $from_env = $ENV{INVENTORY_LEDGER_DIR}) {
        $data->{ledger_dir} = $from_env;
    }
    return $class->new(%$data);
}

sub token_allowed {
    my ($self, $token) = @_;
    return 0 unless defined $token && length $token;
    for my $known (@{ $self->api_tokens }) {
        return 1 if _same($known, $token);
    }
    return 0;
}

# Compares two strings in time independent of where they first differ.
sub _same {
    my ($left, $right) = @_;
    return 0 unless length $left == length $right;
    my $diff = 0;
    $diff |= ord(substr $left, $_, 1) ^ ord(substr $right, $_, 1) for 0 .. length($left) - 1;
    return $diff == 0;
}

sub as_hash {
    my ($self) = @_;
    return {
        ledger_dir => $self->ledger_dir,
        threshold  => $self->threshold,
        api_tokens => scalar @{ $self->api_tokens },
    };
}

1;
