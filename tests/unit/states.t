# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::States qw(parse_states parse_rules class_rules states_to_kill followup_kill addr_of);

sub slurp ($f) { open(my $h, '<', "$FindBin::Bin/data/$f") or die "$f: $!"; local $/; <$h> }

# captured from the lab firewall (OpenBSD 8.0) on 2026-11-26
my $st = parse_states(slurp('pfctl-vvss.txt'));
is(scalar @$st, 43, 'every state parsed');
my ($v) = grep { $_->{id} eq '6b08307f00000bf1' } @$st;
is_deeply([@$v{qw(proto dir far hop peer rule)}], ['udp', 'in', '192.0.2.1:5060', '100.64.1.1', '10.10.0.10:59551', 20], 'in state with route-to');
($v) = grep { $_->{id} eq '6b08307f00000bf2' } @$st;
is_deeply([@$v{qw(dir nat peer far rule)}], ['out', '100.64.1.184:54502', '10.10.0.10:59551', '192.0.2.1:5060', 14], 'out state with NAT');
($v) = grep { $_->{proto} eq 'tcp' && $_->{dir} eq 'in' && $_->{far} eq '3fff:f:2::1[443]' } @$st;
is($v->{hop}, 'fdc8:7b10:9a4e:ff00::2', 'IPv6 tcp in state hop (handle)');
ok((grep { $_->{dir} eq 'out' && ($_->{hop} // '') eq '100.64.2.1' && !defined $_->{nat} } @$st), 'local-source out state with route-to');

my $r = parse_rules(slurp('pfctl-vvsr.txt'));
is_deeply(class_rules($r, 'pbr_nh4_voip'), [20], 'voip inet steering rule');
is_deeply(class_rules($r, 'pbr_nh6_saas'), [23], 'saas inet6 steering rule');
is_deeply(class_rules($r, 'pbr_nh4_bul'), [], 'table name matched exactly');

# voip inet routed to 100.64.1.1: two flows in the capture, each in + out
my ($k, $flows) = states_to_kill($st, class_rules($r, 'pbr_nh4_voip'), ['100.64.1.1']);
is(scalar @$k, 4, 'voip inet via wan1: 2 flows x (in + out)');
ok((grep { $_ eq '6b08307f00000bf1' } @$k) && (grep { $_ eq '6b08307f00000bf2' } @$k), '... both states of the flow');
is_deeply((states_to_kill($st, class_rules($r, 'pbr_nh4_voip'), ['100.64.2.1']))[0], [], 'nothing routed to wan2');
# bulk balanced: only the flow routed to the removed hop goes
($k) = states_to_kill($st, class_rules($r, 'pbr_nh4_bulk'), ['100.64.2.1']);
is(scalar @$k, 2, 'bulk: only the flow via the removed hop');
my %ids = map { $_ => 1 } @$k;
ok(!(grep { $ids{$_->{id}} } grep { ($_->{hop} // '') eq '100.64.1.1' } @$st), '... the flow via wan1 stays');
# the default class (rule 26) has udp/7777 and tcp/80 flows; voip's rule is not touched
($k) = states_to_kill($st, class_rules($r, 'pbr_nh4_default'), ['100.64.1.1']);
%ids = map { $_ => 1 } @$k;
ok(!$ids{'6b08307f00000bf1'}, 'killing default does not touch voip states');
is(scalar(grep { $_->{dir} eq 'in' } grep { $ids{$_->{id}} } @$st), scalar(grep { $_->{dir} eq 'out' } grep { $ids{$_->{id}} } @$st), 'every in state has its out state');
ok(!(grep { ($_->{rule} // -1) >= 28 && ($_->{rule} // -1) <= 31 } grep { $ids{$_->{id}} } @$st), 'probe (local-source) states untouched');


# order: out states before in states (a late reply must not find a translation without
# an in state, or it creates a reverse state on the LAN side)
($k, $flows) = states_to_kill($st, class_rules($r, 'pbr_nh4_voip'), ['100.64.1.1']);
my %dir = map { $_->{id} => $_->{dir} } @$st;
is(join('', map { $dir{$_} eq 'out' ? 'o' : 'i' } @$k), 'ooii', 'out states first');
is_deeply($flows, ['udp 10.10.0.10:38249 192.0.2.1:5060', 'udp 10.10.0.10:59551 192.0.2.1:5060'], 'flow keys');

# followup: what a race can leave behind (lab, 2026-11-26)
my $after = parse_states(<<'X');
all udp 192.0.2.1:5060 -> 10.10.0.10:59551       MULTIPLE:MULTIPLE
   age 00:01:39, expires in 00:01:00, 44:43 pkts, 1804:1247 bytes, rule 13
   id: 00000000000000a1 creatorid: 7940a1cc
all udp 100.64.1.184:54999 (10.10.0.10:38249) -> 192.0.2.1:5060       MULTIPLE:SINGLE
   age 00:00:00, expires in 00:00:30, 1:1 pkts, 29:41 bytes, rule 14
   id: 00000000000000a2 creatorid: 7940a1cc
all udp 192.0.2.1:5060 {100.64.2.1} <- 10.10.0.10:59551       SINGLE:MULTIPLE
   age 00:00:00, expires in 00:00:30, 1:1 pkts, 29:41 bytes, rule 20
   id: 00000000000000a3 creatorid: 7940a1cc
all udp 100.64.2.185:61000 (10.10.0.10:59551) -> 192.0.2.1:5060       MULTIPLE:SINGLE
   age 00:00:00, expires in 00:00:30, 1:1 pkts, 29:41 bytes, rule 15
   id: 00000000000000a4 creatorid: 7940a1cc
all udp 192.0.2.1:5060 {100.64.1.1} <- 10.10.0.10:38249       SINGLE:MULTIPLE
   age 00:00:00, expires in 00:00:30, 1:1 pkts, 29:41 bytes, rule 20
   id: 00000000000000a5 creatorid: 7940a1cc
X
is_deeply(followup_kill($after, $flows, ['100.64.1.1'], ['100.64.1.184']), ['00000000000000a1', '00000000000000a2', '00000000000000a5'],
    'followup: reverse LAN state, out state on the old NAT address, in state on the old hop; the new path stays');
is(addr_of('3fff:1::5[443]'), '3fff:1::5', 'addr_of v6');
is(addr_of('100.64.1.184:54502'), '100.64.1.184', 'addr_of v4');

done_testing;
