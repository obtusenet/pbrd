# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Health qw(parse_cond cond_eval parse_ping_summary parse_ping_ttls parse_fping_line parse_netstat_link
    record_new record_add record_merge window_metrics best_metrics ttl_hops);
use PBR::Config qw(parse_string);

# conditions
my $c = parse_cond('rtt<0.08s');
is($c->{value}, 80, 'rtt in s converted to ms');
is(parse_cond('loss<5%')->{kind}, 'probe', 'loss is a probe metric');
is(parse_cond('util<80')->{value}, 80, 'unit optional');
is(parse_cond('errors<=10/s')->{op}, '<=', '<= accepted');
ok(!eval { parse_cond('loss>5%') }, 'only < and <=');
ok(!eval { parse_cond('rtt<5%') }, 'wrong unit');
ok(!eval { parse_cond('speed<5') }, 'unknown metric');
is(cond_eval(parse_cond('loss<5%'), { loss => 4.9 }), 1, 'pass');
is(cond_eval(parse_cond('loss<5%'), { loss => 5 }), 0, 'fail at the limit with <');
is(cond_eval(parse_cond('loss<=5%'), { loss => 5 }), 1, 'pass at the limit with <=');
is(cond_eval(parse_cond('rtt<80ms'), { loss => 100 }), undef, 'no rtt: unknown');

# ping output without -q (OpenBSD 8.0 format, as in the lab): summary and reply lines
my $r = parse_ping_summary(<<'X');
PING 192.0.2.1 (192.0.2.1): 56 data bytes
64 bytes from 192.0.2.1: icmp_seq=0 ttl=63 time=0.113 ms
64 bytes from 192.0.2.1: icmp_seq=1 ttl=63 time=0.330 ms
64 bytes from 192.0.2.1: icmp_seq=1 ttl=63 time=0.331 ms (DUP!)
64 bytes from 192.0.2.1: icmp_seq=2 ttl=63 time=0.349 ms
64 bytes from 192.0.2.1: icmp_seq=3 ttl=63 time=0.360 ms

--- 192.0.2.1 ping statistics ---
4 packets transmitted, 4 packets received, +1 duplicates, 0.0% packet loss
round-trip min/avg/max/std-dev = 0.113/0.288/0.360/0.102 ms
X
is_deeply([@$r{qw(sent recv)}], [4, 4], 'ping sent/recv');
is_deeply($r->{rtts}, [0.113, 0.330, 0.349, 0.360], 'ping rtts from the reply lines, DUP left out');
my $m = window_metrics(95, $r);
ok(abs($m->{rtt} - 0.288) < 1e-9, 'ping avg from the summary');
is($m->{jitter}, undef, 'jitter unknown below 20 replies');
$r = parse_ping_summary("3 packets transmitted, 0 packets received, 100.0% packet loss\n");
is(window_metrics(95, $r)->{loss}, 100, 'ping all lost');
is(parse_ping_summary("ping: unknown host\n"), undef, 'no summary');

# fping per-packet lines (fping 5.5 lab output)
is_deeply([parse_fping_line('192.0.2.1  : [0], 64 bytes, 0.424 ms (0.424 avg, 0% loss)')], ['192.0.2.1', 0.424, undef], 'fping reply');
is_deeply([parse_fping_line('3fff:f:1::1 : [3], 64 bytes, 1.5 ms (1.2 avg, 0% loss)')], ['3fff:f:1::1', 1.5, undef], 'fping v6 reply');
is_deeply([parse_fping_line('192.0.2.99 : [0], timed out (NaN avg, 100% loss)')], ['192.0.2.99', undef, undef], 'fping timeout');
# --print-ttl (fping 5.5 lab output, 2026-11-27; IPv6 gives the hop limit as "TTL")
is_deeply([parse_fping_line('192.0.2.1    : [0], 64 bytes, 0.171 ms (0.171 avg, 0% loss) (TTL 63)')], ['192.0.2.1', 0.171, 63], 'fping reply ttl');
is_deeply([parse_fping_line('3fff:f:2::1 : [2], 64 bytes, 0.379 ms (0.395 avg, 0% loss) (TTL 63)')], ['3fff:f:2::1', 0.379, 63], 'fping v6 hop limit');
is_deeply([parse_fping_line('192.0.2.99   : [1], timed out (NaN avg, 100% loss)')], ['192.0.2.99', undef, undef], 'fping timeout, --print-ttl');

# ping/ping6 reply lines (OpenBSD 8.0 lab output, 2026-11-27)
my $po = <<'X';
PING 192.0.2.1 (192.0.2.1): 56 data bytes
64 bytes from 192.0.2.1: icmp_seq=0 ttl=63 time=0.093 ms
64 bytes from 192.0.2.1: icmp_seq=1 ttl=63 time=0.101 ms
64 bytes from 192.0.2.1: icmp_seq=2 ttl=59 time=0.120 ms

--- 192.0.2.1 ping statistics ---
3 packets transmitted, 3 packets received, 0.0% packet loss
round-trip min/avg/max/std-dev = 0.093/0.105/0.120/0.011 ms
X
is_deeply(parse_ping_ttls($po), { 63 => 2, 59 => 1 }, 'ping ttls');
is_deeply(parse_ping_ttls("64 bytes from 3fff:f:1::1: icmp_seq=0 hlim=63 time=0.123 ms\n"), { 63 => 1 }, 'ping6 hlim');
is_deeply(parse_ping_summary($po)->{sent}, 3, 'summary still read without -q');

# records keep the ttl counts
my $x = record_new(); record_add($x, 1, 63); record_add($x, 1, 63); record_add($x, undef); record_add($x, 1, 59);
is_deeply($x->{ttl}, { 63 => 2, 59 => 1 }, 'record ttl counts');
record_merge($x, { sent => 1, recv => 1, sum => 1, sumsq => 1, ttl => { 59 => 2 } });
is_deeply($x->{ttl}, { 63 => 2, 59 => 3 }, 'merged');
is(ttl_hops(63), 1, 'hops from 64'); is(ttl_hops(64), 0, 'ttl 64: 0 hops');
is(ttl_hops(117), 11, 'from 128'); is(ttl_hops(240), 15, 'from 255');

# return-path ttl tracker: after 3 cycles
my $tt = PBR::Health::TTL->new(3);
is($tt->feed('k', { 63 => 10 }, 1), undef, 'first value: taken, not reported');
is($tt->get('k')->{ttl}, 63, '... 63');
is($tt->feed('k', {}, 2), undef, 'no replies: nothing');
is($tt->feed('k', { 59 => 10 }, 3), undef, 'blip 1');
is($tt->feed('k', { 59 => 10 }, 4), undef, 'blip 2');
is($tt->feed('k', { 63 => 10 }, 5), undef, 'back before after: no change');
is($tt->get('k')->{changes}, 0, '... none counted');
is($tt->feed('k', { 59 => 10 }, 6), undef, 'move 1');
is($tt->feed('k', undef, 7), undef, 'a cycle without replies counts as neither');
is($tt->feed('k', { 59 => 9, 63 => 1 }, 8), undef, 'move 2');
is_deeply($tt->feed('k', { 59 => 10 }, 9), [63, 59], 'move 3: reported');
is_deeply([@{$tt->get('k')}{qw(ttl was changes at)}], [59, 63, 1, 9], 'state after the change');
is_deeply($tt->get('k')->{seen}, { 59 => 10 }, 'last cycle seen');
# per-packet ECMP alternation: a tie keeps the current value
$tt->feed('e', { 60 => 10 }, 1);
is($tt->feed('e', { 60 => 5, 58 => 5 }, $_), undef, "tie, cycle $_") for 2 .. 6;
is($tt->get('e')->{ttl}, 60, 'tie keeps the current value');
is(PBR::Health::TTL::mode({ 60 => 5, 58 => 5 }), 58, 'tie without a current value: lowest');
is($tt->feed('e', { 61 => 10 }, 7) // 'u', 'u', 'new candidate');
is($tt->feed('e', { 62 => 10 }, 8) // 'u', 'u', 'another candidate restarts the count');
is($tt->get('e')->{n}, 1, '... at 1');
$tt->keep('k');
is($tt->get('e'), undef, 'keep drops other keys');
is_deeply([parse_fping_line('ICMP Network Unreachable from 198.18.2.2 for ICMP Echo sent to 192.0.2.99')], [], 'ICMP error ignored');

# window metrics from per-packet records
my $a = record_new(); record_add($a, $_) for 10, 20, undef, 30;
my $b = record_new(); record_add($b, undef) for 1 .. 4;
$m = window_metrics(95, $a, $b);
is($m->{loss}, 62.5, 'loss over the window');
is($m->{rtt}, 20, 'mean rtt');
is_deeply(window_metrics(95), { sent => 0 }, 'no data: no metrics');

# jitter = PDV, percentile - min (D28), on the windows of R18 (deterministic versions)
sub win (@rtts) { my $x = record_new(); record_add($x, $_) for @rtts; $x }
my @steady = map { 42 + ($_ % 5) * 0.2 } 0 .. 59;                    # 42.0 .. 42.8
my @spike = @steady; $spike[30] = 470;
is(sprintf('%.1f', window_metrics(95, win(@steady))->{jitter}), '0.8', 'wired steady: 0.8');
is(sprintf('%.1f', window_metrics(95, win(@spike))->{jitter}), '0.8', 'one 470 ms reply in 60: still 0.8');
is(sprintf('%.1f', window_metrics(100, win(@spike))->{jitter}), '428.0', 'percentile 100: max - min');
is(sprintf('%.1f', window_metrics(95, win(@steady[0 .. 18], 470))->{jitter}), '0.8', 'nearest rank: 1 slow in 20 is above p95');
is(sprintf('%.1f', window_metrics(95, win(@steady[0 .. 17], 470, 470))->{jitter}), '428.0', '... 2 in 20 reach it');
my @runs = map { $_ >= 20 && $_ < 40 ? 300 : 42 } 0 .. 59;
is(window_metrics(95, win(@runs))->{jitter}, 258, 'a third at 300 in a run: 258');
my @scat = map { $_ % 3 ? 42 : 300 } 0 .. 59;
is(window_metrics(95, win(@scat))->{jitter}, 258, '... scattered: the same');
is(sprintf('%.0f', window_metrics(95, win(@runs))->{rtt}), '128', 'the mean rtt shows the slow third');
my @g5 = map { $_ % 50 ? 55 + ($_ % 11) : 150 } 0 .. 599;             # 55..65, 2% at 150
is(window_metrics(95, win(@g5))->{jitter}, 10, '5G normal: 10 (p95 65 - min 55)');
is(window_metrics(99, win(@g5))->{jitter}, 95, '... p99 reaches the 150 ms replies');
is(window_metrics(95, win(@spike[0 .. 18]))->{jitter}, undef, '19 replies: unknown');
is(window_metrics(95, win(@steady[0 .. 9]), win(@steady[10 .. 29]))->{jitter} > 0, 1, 'pooled over records');
my ($t) = best_metrics(x => { loss => 10, rtt => 1 }, y => { loss => 0, rtt => 50 }, z => { sent => 0 });
is($t, 'y', 'best target: lowest loss first');
($t) = best_metrics(x => { loss => 0, rtt => 9 }, y => { loss => 0, rtt => 5 });
is($t, 'y', 'then lowest rtt');

# netstat <Link> rows (OpenBSD 8.0 lab output; lo0 has no address)
my $ns = parse_netstat_link(<<'X');
Name    Mtu   Network     Address              Ipkts Ifail    Opkts Ofail Colls
lo0     32768 <Link>                               8     0        8     0     0
vio1    1500  <Link>      52:54:00:00:fb:01      152     3      122     4     0
vio1    1500  100.64.1/24 100.64.1.184           152     3      122     4     0
X
is_deeply($ns->{vio1}, { ipkts => 152, ifail => 3, opkts => 122, ofail => 4, colls => 0 }, 'netstat -i');
is($ns->{lo0}{opkts}, 8, 'row without address');
$ns = parse_netstat_link("Name    Mtu   Network     Address               Ibytes     Obytes\nvio1    1500  <Link>      52:54:00:00:fb:01      15834      10908\n");
is_deeply($ns->{vio1}, { ibytes => 15834, obytes => 10908 }, 'netstat -b');

# hysteresis
my $h = PBR::Health::Hyst->new(3, 2);
is(join('', map { $h->feed('k', $_) } 0, 0, 1, 0, 0, 0), '111110', 'down after 3 failing in a row');
is(join('', map { $h->feed('k', $_) } 1, undef, 0, 1, 1), '00001', 'up after 2 passing; unknown keeps state');

# config: require and its validation
my $base = "steer-on em2\nnexthop inet gateway\n";
my $cfg = parse_string($base . "uplink a { interface em0\nprobe 192.0.2.1\ncapacity 10M }\n"
    . "health {\n engine fping\n require loss<50%\n}\nclass c { family inet\nuplinks a\nrequire loss<5% util<80% }\n");
is($cfg->{health}{engine}, 'fping', 'engine');
is_deeply([map { $_->{text} } @{$cfg->{class}{c}{require}}], ['loss<5%', 'util<80%'], 'class require');
ok(!eval { parse_string($base . "uplink a { interface em0 }\nclass c { family inet\nuplinks a\nrequire rtt<5ms }\n") }, 'probe metric without targets');
like($@, qr/no inet probe target/, '... rejected');
ok(!eval { parse_string($base . "uplink a { interface em0 }\nclass c { family inet\nuplinks a\nrequire util<50% }\n") }, 'util without capacity');
like($@, qr/no capacity/, '... rejected');
ok(!eval { parse_string($base . "uplink a { interface em0 }\nhealth {\n timeout 9\n}\nclass c { family inet\nuplinks a }\n") }, 'timeout > interval rejected');

# policy with condition results (D19 fallback)
use PBR::Policy qw(decide);
$cfg = parse_string($base . "uplink a { interface em0\nprobe 192.0.2.1 }\nuplink b { interface em1\nprobe 192.0.2.2 }\n"
    . "health {\n require loss<50%\n}\nclass v { family inet\nuplinks a b\nrequire loss<5% }\n"
    . "class d { family inet\nuplinks a b }\n");
my $st = sub (%cond) { { exists => 1, link => 1, gw => { inet => '192.0.2.254' }, cond => { inet => {%cond} } } };
my $d = decide($cfg, { a => $st->('loss<5%' => 0, 'loss<50%' => 1), b => $st->() });
is_deeply($d->{v}{inet}{members}, ['b'], 'class require: a fails loss<5%, b used');
is($d->{v}{inet}{reason}, 'failover; a: fails loss<5%', 'reason names the condition');
is_deeply($d->{d}{inet}{members}, ['a'], 'class without require keeps a');
$d = decide($cfg, { a => $st->('loss<5%' => 0), b => $st->('loss<5%' => 0) });
is_deeply($d->{v}{inet}{members}, ['a'], 'nobody meets class require: fallback to usable, in order');
like($d->{v}{inet}{reason}, qr/no uplink meets the class conditions; fallback/, '... and says so');
$d = decide($cfg, { a => $st->('loss<50%' => 0), b => $st->() });
is_deeply($d->{d}{inet}{members}, ['b'], 'health require removes a from every class');
like($d->{d}{inet}{reason}, qr/a: fails loss<50%/, '... with the reason');

done_testing;
