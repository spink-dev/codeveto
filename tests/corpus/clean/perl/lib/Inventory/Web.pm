package Inventory::Web;
use Mojo::Base 'Mojolicious', -signatures;

use Inventory::Ledger;

# Mojo::Base enables strict, warnings and utf8 for this file.

sub startup ($self) {
    my $config = $self->plugin('NotYAMLConfig');
    $self->secrets($config->{secrets});

    $self->helper(
        ledger => sub ($c) {
            state $ledger = Inventory::Ledger->new(dir => $config->{ledger_dir});
            return $ledger;
        }
    );

    my $r = $self->routes;
    $r->get('/health')->to(cb => sub ($c) { $c->render(json => {status => 'ok'}) });

    my $api = $r->under('/api' => \&_authorize);
    $api->get('/stock/:sku')->to('stock#show');
    $api->post('/stock/:sku/movements')->to('stock#record');
    $api->get('/stock')->to('stock#index');
    return;
}

sub _authorize ($c) {
    my $token = $c->req->headers->authorization // '';
    $token =~ s/\ABearer\s+//;
    my %allowed = map { $_ => 1 } @{ $c->app->config->{api_tokens} // [] };
    return 1 if length $token && $allowed{$token};
    $c->render(json => {error => 'unauthorized'}, status => 401);
    return undef;
}

package Inventory::Web::Controller::Stock;
use Mojo::Base 'Mojolicious::Controller', -signatures;

sub show ($self) {
    my $sku = uc $self->param('sku');
    return $self->render(json => {error => 'invalid sku'}, status => 400)
        unless $sku =~ /\A[A-Z0-9]{3,32}\z/;
    my $balance = $self->ledger->balance($sku);
    return $self->render(json => {sku => $sku, balance => $balance});
}

sub index ($self) {
    my $totals = $self->ledger->balances;
    my @rows = map { {sku => $_, balance => $totals->{$_}} } sort keys %$totals;
    return $self->render(json => {items => \@rows, count => scalar @rows});
}

sub record ($self) {
    my $sku  = uc $self->param('sku');
    my $body = $self->req->json // {};
    my $ok   = eval {
        $self->ledger->record(
            sku    => $sku,
            delta  => $body->{delta},
            reason => $body->{reason},
        );
    };
    unless ($ok) {
        my $error = $@ || 'unknown error';
        $error =~ s/ at \S+ line \d+\.?\n?\z//;
        $self->app->log->warn("rejected movement for $sku: $error");
        return $self->render(json => {error => 'invalid movement'}, status => 422);
    }
    return $self->render(
        json   => {sku => $sku, balance => $self->ledger->balance($sku)},
        status => 201,
    );
}

1;
