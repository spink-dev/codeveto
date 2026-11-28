package Shop::Plugin;

use strict;
use warnings;

use Carp qw(croak);

## Plugins are loaded by name from the configuration, so the module
## name has to be built at run time.

sub load {
  my ($class, $name) = @_;
  croak "invalid plugin name: $name" unless $name =~ /\A[A-Z]\w*(?:::\w+)*\z/;
  my $module = "Shop::Plugin::$name";
  eval "require $module; 1" or croak "cannot load $module: $@";  ## no critic (ProhibitStringyEval)
  return $module->new;
}

# Each plugin may declare hooks; see Shop::Plugin::Base for the list.
sub hooks {
  my ($self) = @_;
  return @{ $self->{hooks} // [] };
}

1;
