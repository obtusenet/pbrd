# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Config qw(parse_string);
use PBR::Policy qw(decide weighted_shares);
use PBR::PF qw(generate_include weighted_probs class_tables);
use PBR::Control;

# pool weighted (D24)
my $text = <<'EOF';
steer-on em2
nexthop inet  gateway
nexthop inet6 fd00:0:0:ff00::/64
uplink a {
	interface em0
	weight 3
}
uplink b {
	interface em1
}
uplink c {
	interface em3
	weight 2
}
class bk {
	uplinks a b c
	mode balance
	pool weighted
	on-change kill
}
EOF
my $cfg = parse_string($text);
my $c = $cfg->{class}{bk};

# probabilities: rule i wins with w_i / W overall
my @p = weighted_probs($cfg, $c);
is_deeply([map { sprintf '%.2f', $_ } @p], ['100.00', '25.00', '33.33'], 'probabilities 100, 1/4, 2/6');
my ($pa, $pb, $pc) = map { $_ / 100 } @p;
my %win = (c => $pc, b => $pb * (1 - $pc), a => $pa * (1 - $pb) * (1 - $pc));
is(sprintf('%.4f %.4f %.4f', @win{qw(a b c)}), '0.5000 0.1667 0.3333', 'overall shares 3:1:2');

my $inc = generate_include($cfg);
like($inc, qr/^table <pbr_w4_bk_1> persist$/m, 'per-uplink table');
unlike($inc, qr/pbr_nh4_bk/, 'no single class table');
like($inc, qr/^pass in on \{ em2 \} inet\s+to ! <pbr_local> tagged bk route-to <pbr_w4_bk_1> round-robin$/m, 'first rule unconditional');
like($inc, qr/^pass in on \{ em2 \} inet\s+to ! <pbr_local> tagged bk probability 25% route-to <pbr_w4_bk_2> round-robin$/m, 'second rule 25%');
like($inc, qr/^pass in on \{ em2 \} inet6 to ! <pbr_local> tagged bk probability 33.33% route-to <pbr_w6_bk_3> round-robin$/m, 'third rule 33.33%, v6');
my @r = $inc =~ /^pass in .* tagged bk .*route-to <pbr_w4_bk_(\d)>/mg;
is("@r", '1 2 3', 'rules in uplink order (pf: last match wins)');

# shares with members out: an out uplink's weight is split evenly among the members
my $sh = weighted_shares($cfg, $c, [qw(a b c)]);
is(join(' ', map { sprintf '%s=%.3f', $_, $sh->{$_} } qw(a b c)), 'a=0.500 b=0.167 c=0.333', 'shares, all members');
$sh = weighted_shares($cfg, $c, [qw(b c)]);
is(join(' ', map { sprintf '%s=%.3f', $_, $sh->{$_} } qw(b c)), 'b=0.417 c=0.583', 'a out: its half split over b and c');

my $up = sub ($gw4, $link = 1) { { exists => 1, link => $link, gw => { inet => $gw4, inet6 => 'fe80::1%x' },
    addr4 => [], addr6 => [] } };
my %st = (a => $up->('10.0.1.1'), b => $up->('10.0.2.1'), c => $up->('10.0.3.1'));
my $d = decide($cfg, \%st);
is($d->{bk}{inet}{reason}, 'balance weighted a 50% b 17% c 33%', 'reason shows the shares');
$st{a} = $up->('10.0.1.1', 0);
$d = decide($cfg, \%st);
like($d->{bk}{inet}{reason}, qr/\Abalance weighted b 42% c 58%; a: link down\z/, 'reason with a down');

# tables written by apply: members their own hop, the others every member's
my %tab;
{
	no warnings 'redefine';
	local *PBR::Control::table_replace = sub ($self, $t, @a) { $tab{$t} = [@a]; 1 };
	local *PBR::Control::handle_route = sub { 'fe80::1%x' };
	local *PBR::Control::change = sub { 1 };
	my $ctl = PBR::Control->new(cfg => $cfg, log => sub { });
	my $h = $ctl->apply({ states => \%st, self => { inet => [], inet6 => [], bcast => [] } }, $d);
	is_deeply($tab{pbr_w4_bk_1}, ['10.0.2.1', '10.0.3.1'], 'a down: its table holds the members');
	is_deeply($tab{pbr_w4_bk_2}, ['10.0.2.1'], 'b: own hop');
	is_deeply($tab{pbr_w4_bk_3}, ['10.0.3.1'], 'c: own hop');
	is_deeply($tab{pbr_w6_bk_2}, ['fd00:0:0:ff00::2'], 'v6: own handle');
	is_deeply($h->{pbr_w4_bk_1}, ['10.0.2.1', '10.0.3.1'], 'apply returns per-table hops (on-change kill)');
}
is_deeply([map { $_->[1] } class_tables($c, 'inet')], [qw(a b c)], 'class_tables: uplink per table');

# configuration errors
for ([ 'sticky', "\tpool weighted sticky-address", qr/cannot be sticky/ ],
     [ 'not balance', "\tpool weighted\n\tmode failover", qr/pool weighted needs mode balance/ ]) {
	my ($what, $repl, $re) = @$_;
	my $t = $text =~ s/\tmode balance\n\tpool weighted/$repl/r;
	eval { parse_string($t) };
	like($@, $re, "error: $what");
}
# table names fit pf's 31 characters
eval { parse_string($text =~ s/uplink c \{/uplink c234567890123456789012 {/r =~ s/uplinks a b c/uplinks a b c234567890123456789012/r) };
like($@, qr/bad uplink name .*max 21/, '22-character uplink name rejected');
my $long = eval { parse_string($text =~ s/class bk/class k2345678901234567890k/r
    =~ s/uplink c \{/uplink c2345678901234567890c {/r =~ s/uplinks a b c$/uplinks a b c2345678901234567890c/mr) };
ok($long, '21-character class and uplink names accepted') or diag $@;
my ($longest) = sort { length $b <=> length $a } generate_include($long) =~ /<([^>]+)>/g;
ok(length $longest <= 31, "longest table name fits ($longest, " . length($longest) . ")");

done_testing;
