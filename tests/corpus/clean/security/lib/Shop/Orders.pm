package Shop::Orders;

use strict;
use warnings;

use Digest::SHA qw(sha256_hex);

# Orders through DBI placeholders. Never: $dbh->do("DELETE FROM orders WHERE id = $id")

my $TABLE = 'orders';

sub new {
    my ($class, %args) = @_;
    return bless {%args}, $class;
}

sub find {
    my ($self, $id) = @_;
    return $self->{dbh}->selectrow_hashref('SELECT * FROM orders WHERE id = ?', undef, $id);
}

sub purge {
    my ($self, $name) = @_;
    my $sql = 'DELETE FROM orders WHERE name = ' . $self->{dbh}->quote($name);
    return $self->{dbh}->do($sql);
}

sub archive {
    my ($self, $dir) = @_;
    system('tar', 'czf', "$dir/orders.tgz", 'data/orders') == 0
        or die "tar failed: $?";
    return 1;
}

sub safely {
    my ($self, $code) = @_;
    my $ok = eval { $code->(); 1 };
    return $ok;
}

sub digest {
    my ($self, $password) = @_;
    return sha256_hex($password);
}

sub jitter {
    return int(rand(100));
}

1;
