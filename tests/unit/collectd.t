# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
# contrib/collectd-pbr (D30): PUTVAL lines for collectd's Exec plugin from the state file.
use v5.36;
use Test::More;
use FindBin;
use File::Temp qw(tempdir);

my $top = "$FindBin::Bin/../..";
my $dir = tempdir(CLEANUP => 1);
open(my $in, '<', "$FindBin::Bin/data/state.txt") or die $!;
my $state = do { local $/; <$in> };

# the lab capture, made current: written now by a live process (this test)
sub run ($text, @args) {
	open(my $fh, '>', "$dir/state") or die $!;
	print $fh $text;
	close $fh;
	local $ENV{COLLECTD_HOSTNAME} = 'fw.example.com';
	local $ENV{COLLECTD_INTERVAL} = '10.000';
	open(my $p, '-|', $^X, "$top/contrib/collectd-pbr", '-1', '-f', "$dir/state", @args) or die $!;
	my @l = <$p>;
	close $p;
	chomp @l;
	return \@l;
}
my $now = time;
my $cur = $state =~ s/^pid \d+$/pid $$/mr =~ s/^time \d+$/time $now/mr;
my $l = run($cur);
my %v = map { /\APUTVAL "fw\.example\.com\/([^"]+)" interval=10\.000 N:(\S+)\z/ ? ($1 => $2) : ('BAD LINE' => $_) } @$l;
ok(!exists $v{'BAD LINE'}, 'every line is a PUTVAL') or diag($v{'BAD LINE'});
ok($v{'pbr-pbrd/gauge-age'} >= 0 && $v{'pbr-pbrd/gauge-age'} < 5, 'age');
is($v{'pbr-wan1/gauge-link'}, 1, 'link up');
is($v{'pbr-wan1/bitrate-in'}, 17212, 'bitrate in');
is($v{'pbr-wan1/percent-util'}, 0.1, 'util');
is($v{'pbr-wan1/gauge-errors'}, 0, 'errors');
is($v{'pbr-wan1/ping-inet'}, 0.37, 'uplink rtt');
is($v{'pbr-wan1/ping_droprate-inet'}, 0, 'uplink loss as a ratio');
is($v{'pbr-wan1/gauge-jitter-inet'}, 0.25, 'uplink jitter');
is($v{'pbr-wan1/ping-inet6-3fff_f_1__1'}, 0.22, 'target rtt; IPv6 colons become _');
is($v{'pbr-wan1/ping-inet-192.0.2.1'}, 0.37, 'IPv4 target keeps its dots');
is($v{'pbr-wan2/gauge-ttl-inet-198.51.100.1'}, 63, 'ttl');
is($v{'pbr-wan1/gauge-cond-inet-loss_lt_5pct'}, 1, 'condition loss<5%');
is($v{'pbr-wan1/gauge-cond-inet6-rtt_lt_80ms'}, 1, 'condition rtt<80ms');
is($v{'pbr-class-voip/gauge-inet-wan1'}, 1, 'class uses an uplink');
is($v{'pbr-class-voip/gauge-inet-wan2'}, 0, '... and not the other');
is($v{'pbr-class-bulk/gauge-inet6-wan2'}, 1, 'balance: both');
is($v{'pbr-class-saas/ping-inet-wan1'}, 0.50, 'best-path path rtt');
is(scalar(grep { /^pbr-class-/ } keys %v), 10 * 2 + 8 * 3, 'class values: 10 class/af x 2 uplinks, 8 paths x 3');

# unknown values, a failing condition, a ratio
my $bad = $cur =~ s/^probe wan2 inet best .*$/probe wan2 inet best - loss 25.00 rtt - jitter - sent 40/mr
    =~ s/^cond wan2 inet loss<5% pass$/cond wan2 inet loss<5% FAIL/mr
    =~ s/^(iface wan2 .*)util \S+/$1util -/mr =~ s/^uplink wan2 link up/uplink wan2 link down/mr;
%v = map { /\APUTVAL "[^\/]+\/([^"]+)" \S+ N:(\S+)\z/ ? ($1 => $2) : () } @{run($bad)};
is($v{'pbr-wan2/ping-inet'}, 'U', 'unknown rtt is U');
is($v{'pbr-wan2/ping_droprate-inet'}, 0.25, 'loss 25% is 0.25');
is($v{'pbr-wan2/gauge-cond-inet-loss_lt_5pct'}, 0, 'failing condition is 0');
is($v{'pbr-wan2/percent-util'}, 'U', 'util unknown');
is($v{'pbr-wan2/gauge-link'}, 0, 'link down');

# -T: no per-target values
%v = map { /\APUTVAL "[^\/]+\/([^"]+)"/ ? ($1 => 1) : () } @{run($cur, '-T')};
ok(!grep({ /-192\.0\.2\.|-3fff_|gauge-ttl-/ } keys %v), '-T: no target or ttl values');
ok($v{'pbr-wan1/ping-inet'}, '-T: uplink values stay');

# stale: pbrd gone, or not written for three health intervals: only the age
my $dead = 2**22 + 12345;   # beyond pid_max, never a live process
$l = run($cur =~ s/^pid \d+$/pid $dead/mr);
is(scalar @$l, 1, 'pbrd not running: one value');
like($l->[0], qr{/pbr-pbrd/gauge-age" }, '... the age');
$l = run($cur =~ s/^time \d+$/'time ' . ($now - 60)/mer);
is(scalar @$l, 1, 'not written for 60 s (interval 2): only the age');
like($l->[0], qr{N:6\d\.\d\z}, '... about 60 s');
$l = run(undef // '');
is_deeply($l, ['PUTVAL "fw.example.com/pbr-pbrd/gauge-age" interval=10.000 N:U'], 'empty file: age unknown');
done_testing;
