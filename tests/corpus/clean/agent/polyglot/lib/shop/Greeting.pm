package Shop::Greeting;

use strict;
use warnings;

# no critic is needed in this module: it uses no string eval.
## use critic

sub new {
    my ($class, %args) = @_;
    return bless { name => $args{name} // 'guest' }, $class;
}

sub text {
    my ($self) = @_;
    return "Hello, $self->{name}";
}

1;

__END__

=head1 NAME

Shop::Greeting - greets a customer by name

=cut
