# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Health qw(parse_cond cond_eval parse_ping_summary parse_fping_line parse_netstat_link
    record_new record_add window_metrics best_metrics);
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

# ping summary (OpenBSD 8.0 lab output)
my $r = parse_ping_summary(<<'X');
--- 192.0.2.1 ping statistics ---
4 packets transmitted, 4 packets received, 0.0% packet loss
round-trip min/avg/max/std-dev = 0.113/0.288/0.360/0.102 ms
X
is_deeply([@$r{qw(sent recv)}], [4, 4], 'ping sent/recv');
my $m = window_metrics($r);
ok(abs($m->{rtt} - 0.288) < 1e-9 && abs($m->{jitter} - 0.102) < 1e-9, 'ping avg and sd recovered');
$r = parse_ping_summary("3 packets transmitted, 0 packets received, 100.0% packet loss\n");
is(window_metrics($r)->{loss}, 100, 'ping all lost');
is(parse_ping_summary("ping: unknown host\n"), undef, 'no summary');

# fping per-packet lines (fping 5.5 lab output)
is_deeply([parse_fping_line('192.0.2.1  : [0], 64 bytes, 0.424 ms (0.424 avg, 0% loss)')], ['192.0.2.1', 0.424], 'fping reply');
is_deeply([parse_fping_line('3fff:f:1::1 : [3], 64 bytes, 1.5 ms (1.2 avg, 0% loss)')], ['3fff:f:1::1', 1.5], 'fping v6 reply');
is_deeply([parse_fping_line('192.0.2.99 : [0], timed out (NaN avg, 100% loss)')], ['192.0.2.99', undef], 'fping timeout');
is_deeply([parse_fping_line('ICMP Network Unreachable from 198.18.2.2 for ICMP Echo sent to 192.0.2.99')], [], 'ICMP error ignored');

# window metrics from per-packet records
my $a = record_new(); record_add($a, $_) for 10, 20, undef, 30;
my $b = record_new(); record_add($b, undef) for 1 .. 4;
$m = window_metrics($a, $b);
is($m->{loss}, 62.5, 'loss over the window');
is($m->{rtt}, 20, 'mean rtt');
ok(abs($m->{jitter} - sqrt(200 / 3)) < 1e-9, 'population sd');
is_deeply(window_metrics(), { sent => 0 }, 'no data: no metrics');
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
