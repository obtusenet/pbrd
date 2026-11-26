# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::BestPath;

my $c = { name => 'saas', by => 'rtt', margin => 20, min_diff => [5, 'ms'], hold => 6 };
my @ok = qw(wan2 wan1);
is(PBR::BestPath::wanted($c, \@ok, { wan2 => 0.5, wan1 => 0.4 }), 'wan2', 'tiny difference: preferred');
is(PBR::BestPath::wanted($c, \@ok, { wan2 => 30, wan1 => 0.4 }), 'wan1', 'clearly better: wan1');
is(PBR::BestPath::wanted($c, \@ok, { wan2 => 100, wan1 => 90 }), 'wan2', '10% better: within margin');
is(PBR::BestPath::wanted($c, \@ok, { wan2 => 100, wan1 => 70 }), 'wan1', '30% and 30 ms better');
is(PBR::BestPath::wanted($c, \@ok, { wan2 => 4, wan1 => 1 }), 'wan2', '75% better but under min-diff');
is(PBR::BestPath::wanted($c, \@ok, { wan1 => 9 }), 'wan1', 'only wan1 has data');
is(PBR::BestPath::wanted($c, \@ok, {}), 'wan2', 'no data: first');

my $bp = PBR::BestPath->new;
my ($u, $n) = $bp->pick($c, 'inet', \@ok, { wan2 => 0.4, wan1 => 0.4 }, 100);
is($u, 'wan2', 'start: preferred');
($u, $n) = $bp->pick($c, 'inet', \@ok, { wan2 => 30, wan1 => 0.4 }, 102);
is($u, 'wan2', 'wan1 wanted: not before hold');
like($n, qr/wan1 wanted, switching in 6s/, '... note says so');
($u) = $bp->pick($c, 'inet', \@ok, { wan2 => 30, wan1 => 0.4 }, 107.9);
is($u, 'wan2', 'still holding at 5.9 s');
($u, $n) = $bp->pick($c, 'inet', \@ok, { wan2 => 30, wan1 => 0.4 }, 108);
is($u, 'wan1', 'switched after hold');
($u) = $bp->pick($c, 'inet', \@ok, { wan2 => 0.5, wan1 => 0.4 }, 110);
is($u, 'wan1', 'wan2 good again: back only after hold');
($u) = $bp->pick($c, 'inet', \@ok, { wan2 => 30, wan1 => 0.4 }, 112);
is($u, 'wan1', 'want flips back to current: hold reset');
($u) = $bp->pick($c, 'inet', \@ok, { wan2 => 0.5, wan1 => 0.4 }, 113);
($u) = $bp->pick($c, 'inet', \@ok, { wan2 => 0.5, wan1 => 0.4 }, 118);
is($u, 'wan1', 'hold counts from 113, not 110');
($u) = $bp->pick($c, 'inet', \@ok, { wan2 => 0.5, wan1 => 0.4 }, 119);
is($u, 'wan2', 'back to preferred after hold');
($u, $n) = $bp->pick($c, 'inet', ['wan1'], { wan2 => 0.5, wan1 => 0.4 }, 120);
is($u, 'wan1', 'current unusable: switch at once');
like($n, qr/wan2 not usable/, '... and says so');
($u) = $bp->pick($c, 'inet6', \@ok, {}, 120);
is($u, 'wan2', 'families are independent');

done_testing;
