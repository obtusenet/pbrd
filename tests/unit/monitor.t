# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Monitor;
use PBR::Config qw(parse_string duration);
use PBR::Policy qw(decide why_not);

# route -n monitor lines as printed by OpenBSD 8.0 (lab, 2026-11-26)
my $f = PBR::Monitor::Filter->new;
is($f->line('got message of size 200 on Thu Nov 26 11:33:43 2026'), undef, 'header ignored');
is($f->line('RTM_IFINFO: iface status change: len 200, if# 2, name vio1, link: no carrier, mtu: 1500, flags:<UP,BROADCAST,RUNNING>'),
    'RTM_IFINFO vio1 link no carrier', 'link change is an event');
is($f->line('RTM_DELADDR: address being removed from iface: len 120, if# 2, name vio1, metric 0, flags:'),
    'RTM_DELADDR vio1', 'address removal is an event');
is($f->line('RTM_ADD: Add Route: len 296, priority 10, table 0, if# 2, name vio1, pid: 51628, seq 5, errno 0'),
    undef, 'route add waits for its flags line');
is($f->line('flags:<UP,GATEWAY,DONE,STATIC>'), 'RTM_ADD vio1', 'gateway route add is an event');
$f->line('RTM_ADD: Add Route: len 224, priority 1, table 0, if# 3, name vio3, pid: 0, seq 0, errno 0');
is($f->line('flags:<UP,HOST,DONE,LLINFO,CLONED>'), undef, 'ARP/ND entry is not');
$f->line('RTM_ADD: Add Route: len 232, priority 0, table 0, if# 2, name vio1, pid: 19102, seq 6, errno 17');
is($f->line('flags:<UP,GATEWAY,DONE>'), undef, 'failed request (errno 17) is not');
is($f->line('RTM_PROPOSAL: config proposal: len 232, source dhcp, table 0, if# 2, name vio1, pid: 19102, seq 5, errno 0'),
    undef, 'proposal is not');
is($f->line('flags:<UP>'), undef, 'stray flags line is not');

# a deleted neighbour entry (ndp -d of an IPv6 gateway, lab 2026-11-27) is reported with its
# address, and is not a decision event; an added one is not reported (D26)
my @del = split /\n/, <<'X';
got message of size 256 on Fri Nov 27 01:54:35 2026
RTM_DELETE: Delete Route: len 256, priority 9, table 0, if# 3, name vio2, pid: 66730, seq 2, errno 0
flags:<UP,HOST,DONE,LLINFO,CLONED,CACHED>
fmask:
use:     1824   mtu:        0    expire:        2 
locks:  inits: 
sockaddrs: <DST,GATEWAY,NETMASK,IFP,IFA>
 fe80::4419:62ff:feea:a762%vio2 link#3 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 52:54:00:00:fb:02 fe80::5054:ff:fe00:fb02%vio2
got message of size 224 on Fri Nov 27 01:54:36 2026
RTM_RESOLVE: Route created by cloning: len 224, priority 9, table 0, if# 3, name vio2, pid: 0, seq 0, errno 0
flags:<UP,HOST,DONE,LLINFO,CLONED,CACHED>
fmask:
use:        0   mtu:        0    expire:        0 
locks:  inits: 
sockaddrs: <DST,GATEWAY,IFP,IFA>
 fe80::4419:62ff:feea:a762%vio2 46:19:62:ea:a7:62 52:54:00:00:fb:02 fe80::5054:ff:fe00:fb02%vio2
X
$f = PBR::Monitor::Filter->new;
is_deeply([grep { defined } map { $f->line($_) } @del], ['neighbour gone fe80::4419:62ff:feea:a762%vio2'],
    'neighbour entry deleted: reported once, with its address; re-created: not reported');
$f->line('RTM_DELETE: Delete Route: len 256, priority 8, table 0, if# 2, name vio1, pid: 1, seq 2, errno 0');
is($f->line('flags:<UP,GATEWAY,DONE,STATIC>'), 'RTM_DELETE vio1', 'route delete is still an event');
is($f->line('sockaddrs: <DST,GATEWAY,NETMASK>'), undef, '... and its address line is not a neighbour');
is($f->line(' default 100.64.1.1 default'), undef, '...');
$f->line('RTM_DELETE: Delete Route: len 256, priority 8, table 0, if# 2, name vio1, pid: 1, seq 2, errno 3');
is($f->line('flags:<UP,HOST,DONE,LLINFO>'), undef, 'failed neighbour delete (errno) is not reported');
is($f->line('sockaddrs: <DST,GATEWAY>'), undef, '...');
is($f->line(' 100.64.1.1 link#2'), undef, '... nor its address');

# link-up hold
my $h = PBR::Monitor::Hold->new(5);
is($h->update('a', 1, 100), 0, 'up at start: not held');
is($h->update('a', 0, 101), 0, 'down: not held (just not eligible)');
is($h->update('a', 1, 102), 5, 'back up: held 5s');
is($h->update('a', 1, 104.5), 2.5, 'still held');
is($h->update('a', 0, 105), 0, 'flap down');
is($h->update('a', 1, 106), 5, 'hold restarts after a flap');
is($h->update('a', 1, 111), 0, 'released after 5s up');
is($h->update('b', 0, 100), 0, 'down at start');
is($h->update('b', 1, 101), 5, 'up after down at start: held');
is(PBR::Monitor::Hold->new(0)->update('c', 1, 1), 0, 'hold 0: never held');

# health block and durations
is(duration('5'), 5, 'duration bare');
is(duration('500ms'), 0.5, 'duration ms');
is(duration('2m'), 120, 'duration m');
is(duration('5x'), undef, 'bad duration');
my $base = "steer-on em2\nnexthop inet gateway\nuplink a { interface em0 }\nuplink b { interface em1 }\n"
    . "class c { tag c\nfamily inet\nuplinks a b }\n";
my $cfg = parse_string($base);
is_deeply([@{$cfg->{health}}{qw(link_up_hold interval engine probes window down_after up_after)}],
    [5, 5, 'ping', 5, 12, 3, 5], 'health defaults');
$cfg = parse_string($base . "health {\n link-up-hold 30s\n interval 2\n}\n");
is($cfg->{health}{link_up_hold}, 30, 'link-up-hold');
is($cfg->{health}{interval}, 2, 'interval');
ok(!eval { parse_string($base . "health {\n interval 0\n}\n") }, 'interval 0 rejected');
like($@, qr/at least 1s/, '... with a reason');
ok(!eval { parse_string($base . "health {\n flap 3\n}\n") }, 'unknown health keyword');
ok(!eval { parse_string($base . "health 3\n") }, 'health without block');

# held uplinks are not eligible; the reason says so
my $s = sub ($held) { { exists => 1, link => 1, held => $held, gw => { inet => '192.0.2.1' } } };
is(why_not($s->(0), 'inet'), undef, 'not held: eligible');
is(why_not($s->('3.5'), 'inet'), 'link up, held 3.5s more', 'held: not eligible');
my $d = decide($cfg, { a => $s->('2.0'), b => $s->(0) });
is_deeply($d->{c}{inet}{members}, ['b'], 'held uplink skipped');
is($d->{c}{inet}{reason}, 'failover; a: link up, held 2.0s more', 'reason names the hold');

done_testing;
