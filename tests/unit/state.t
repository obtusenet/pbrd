# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
# The state file as an interface (D29): PBR::State reads what pbrd writes.
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::State qw(parse_state);

sub slurp ($f) { open(my $h, '<', "$FindBin::Bin/data/$f") or die "$f: $!"; local $/; <$h> }

# lab capture, OpenBSD 8.0, 2026-12-18 (2 uplinks, 2 families, best-path and weighted classes)
my $s = parse_state(slurp('state.txt'));
is($s->{format}, 1, 'format 1');
is($PBR::State::FORMAT, 1, 'pbrd writes format 1');
like($s->{pid}, qr/\A\d+\z/, 'pid');
is_deeply($s->{health}, { engine => 'fping', interval => 2, probes => 10, window => 10, down_after => 3,
    up_after => 5, jitter_percentile => 95 }, 'health: dashes become underscores, numbers numbers');
is_deeply([map { $_->{name} } @{$s->{uplinks}}], ['wan1', 'wan2'], 'uplinks in file order');
my $w1 = $s->{uplink}{wan1};
is($w1->{link}, 'up', 'link');
is($w1->{held_until}, 0, 'held-until');
is($w1->{gw4}, '100.64.1.1', 'gw4');
like($w1->{gw6}, qr/\Afe80::.*%vio1\z/, 'gw6 with scope');
is_deeply([sort keys %{$w1->{iface}}], [qw(errors in_bps out_bps util)], 'iface fields');
my $p = $w1->{probe}{inet};
is($p->{best}, '192.0.2.1', 'probe best');
is($p->{sent}, 100, 'probe sent');
ok(defined $p->{rtt} && $p->{rtt} == $p->{rtt} + 0, 'rtt is a number');
is_deeply([map { $_->{target} } @{$p->{targets}}], ['192.0.2.1'], 'targets');
is_deeply([map { "$_->{condition}=$_->{pass}" } @{$p->{conditions}}],
    ['loss<5%=1', 'loss<50%=1', 'rtt<80ms=1', 'util<80%=1'], 'conditions');
is(scalar @{$w1->{ttl}}, 4, 'ttl lines of wan1');
is_deeply($w1->{ttl}[0], { af => 'inet', target => '192.0.2.1', ttl => 63, changes => 0, changed_at => undef,
    was => undef, seen => { 63 => 10 } }, 'ttl: at 0 and was - are unknown');
is(scalar @{$s->{paths}}, 8, 'paths');
is_deeply($s->{paths}[0], { class => 'saas', af => 'inet', uplink => 'wan2', loss => 0, rtt => 0.44, jitter => 0.17, sent => 100 }, 'path');
is_deeply($s->{classes}{bulk}{inet6}, { members => ['wan1', 'wan2'], reason => 'balance' }, 'class members');
is($s->{classes}{backup}{inet}{reason}, 'balance weighted wan1 75% wan2 25%', 'reason to the end of the line');
is($s->{classes}{saas}{inet}{reason}, 'best-path by rtt wan2 0.44 wan1 0.50', 'reason keeps its numbers as text');

# compatibility within a format: unknown kinds and trailing fields are ignored
$s = parse_state(<<'X');
format 1
pid 42
time 1797608702
uplink wan1 link down held-until 1797608710.5 gw4 - gw6 - future 7
iface wan1 in 0 out 0 util - errors 0.00 drops 3
probe wan1 inet best - loss - rtt - jitter - sent 0 newmetric 1.5
cond wan1 inet loss<5% FAIL
ttl wan1 inet 9.9.9.9 52 changes 2 at 1797600000 was 57 seen 52:7,57:3 x 1
widget wan1 something
class voip inet - : no uplink meets the class conditions; fallback : with a colon
X
my $u = $s->{uplink}{wan1};
is($u->{link}, 'down', 'link down');
is($u->{held_until}, 1797608710.5, 'held-until');
is($u->{gw4}, undef, 'gw4 unknown');
ok(!exists $u->{future}, 'unknown uplink field not copied');
is($u->{iface}{util}, undef, 'util unknown without capacity');
ok(!exists $u->{iface}{drops}, 'unknown iface field ignored');
is_deeply($u->{probe}{inet}, { best => undef, loss => undef, rtt => undef, jitter => undef, sent => 0,
    targets => [], conditions => [{ condition => 'loss<5%', pass => 0 }] }, 'unknown metrics, FAIL');
is_deeply($u->{ttl}[0], { af => 'inet', target => '9.9.9.9', ttl => 52, changes => 2, changed_at => 1797600000,
    was => 57, seen => { 52 => 7, 57 => 3 } }, 'ttl change');
is_deeply($s->{classes}{voip}{inet}, { members => [], reason => 'no uplink meets the class conditions; fallback : with a colon' },
    "members '-'; the reason runs to the end");

# before format 1 (pbrd 0.11 and older): no format line, empty members written as nothing
$s = parse_state("pid 1\nclass voip inet  : x\n");
is($s->{format}, 0, 'no format line: 0');
is_deeply($s->{classes}{voip}{inet}, { members => [], reason => 'x' }, 'old empty members');
is_deeply(parse_state(''), { format => 0, uplinks => [], uplink => {}, paths => [], classes => {} }, 'empty file');
done_testing;
