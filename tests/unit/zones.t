# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
# steer-rules off (D25): the admin's zone anchors route-to the class tables themselves.
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Config qw(parse_string);
use PBR::PF qw(generate_include);
use PBR::States qw(parse_states parse_rules class_rules states_to_kill);

sub slurp ($f) { open(my $h, '<', "$FindBin::Bin/data/$f") or die "$f: $!"; local $/; <$h> }

my $base = <<'EOF';
steer-rules off
nexthop inet6 fdc8:7b10:9a4e:ff00::/64
uplink wan1 { interface vio1 }
uplink wan2 { interface vio2 }
class voip {
	uplinks wan1 wan2
	on-change kill
}
class bulk {
	uplinks wan1 wan2
	mode balance
}
EOF

# configuration
my $c = parse_string($base);
is($c->{steer_rules}, 0, 'steer-rules off');
is_deeply($c->{steer_on}, [], 'no steer-on needed');
is(parse_string("steer-rules on\nsteer-on vio3\n" . ($base =~ s/steer-rules off\n//r))->{steer_rules}, 1, 'steer-rules on');
is(parse_string("steer-on vio3\n" . ($base =~ s/steer-rules off\n//r))->{steer_rules}, 1, 'on by default');
my @bad = (
	['steer-on with off', sub { $_[0] . "steer-on vio3\n" }, qr/:1: steer-on has no effect with steer-rules off/],
	['tag with off', sub { $_[0] =~ s/class voip \{/class voip {\n tag sip/r }, qr/:6: class voip: 'tag' has no effect with steer-rules off/],
	['pool with off', sub { $_[0] =~ s/mode balance/mode balance\n pool least-states/r }, qr/class bulk: 'pool' has no effect with steer-rules off/],
	['weighted with off', sub { $_[0] =~ s/mode balance/mode balance\n pool weighted/r }, qr/class bulk: pool weighted needs pbrd's steering rules/],
	['bad value', sub { $_[0] =~ s/steer-rules off/steer-rules no/r }, qr/steer-rules takes on or off/],
	['on needs steer-on', sub { $_[0] =~ s/steer-rules off/steer-rules on/r }, qr/no 'steer-on' interface/],
);
for my $b (@bad) {
	my ($what, $f, $re) = @$b;
	eval { parse_string($f->($base)) };
	like($@, $re, "error: $what");
}
# two classes may share a tag name nobody uses
is(scalar @{parse_string($base =~ s/class bulk/class voip2/r)->{classes}}, 2, 'classes without tags');

# the include: tables and the firewall's own rules, no steering rules
my $inc = generate_include($c);
unlike($inc, qr/\btagged\b|^pass in/m, 'no steering rules');
like($inc, qr/^table <pbr_nh4_voip> persist$/m, 'class table inet');
like($inc, qr/^table <pbr_nh6_bulk> persist$/m, 'class table inet6');
like($inc, qr/^table <pbr_local> persist$/m, 'pbr_local');
like($inc, qr/^pass out on ! vio1 inet\s+from <pbr_addr4_wan1> to ! <pbr_local> route-to <pbr_hop4_wan1>$/m, 'firewall-originated rule');
like($inc, qr/^# steer-rules off: no steering rules/m, 'says why');

# on-change kill finds the class's rules inside anchors (lab capture, OpenBSD 8.0, 2026-11-26,
# a zone pf.conf: anchor "lan" is @2, "wan" @3 on vio1 and @4 on vio2). It was taken with
# steer-rules on, so the include's steering rules (main @5-@16) route to the tables too.
my $r = parse_rules(slurp('pfctl-a-vvsr-zones.txt'));
is_deeply(class_rules($r, 'pbr_nh4_voip'), ['2:6', '5'], 'voip inet: anchor 2 rule 6, and main rule 5');
is_deeply(class_rules($r, 'pbr_nh6_voip'), ['2:7', '6'], 'voip inet6: anchor 2 rule 7, and main rule 6');
is_deeply(class_rules($r, 'pbr_nh4_saas'), ['2:4', '7'], 'saas inet');
like($r->{1}, qr/\Apass quick on vio0\b/, 'main ruleset rule');
like($r->{'3:1'}, qr/nat-to \(vio1:0/, 'wan anchor on vio1');
like($r->{'4:1'}, qr/nat-to \(vio1:0/, 'wan anchor on vio2, its own key');
is($r->{'3:0'}, 'block return log all', 'anchor rule 0');

my $st = parse_states(slurp('pfctl-vvss-zones.txt'));
my ($v) = grep { $_->{id} eq '6b086dc200000841' } @$st;
is_deeply([@$v{qw(dir hop peer rule)}], ['in', '100.64.1.1', '10.10.0.10:41998', '2:6'], 'in state from anchor rule');
($v) = grep { $_->{id} eq '6b086dc200000842' } @$st;
is_deeply([@$v{qw(dir nat rule)}], ['out', '100.64.1.184:65469', '3:22'], 'out state from the wan anchor');
my ($k) = states_to_kill($st, class_rules($r, 'pbr_nh4_voip'), ['100.64.1.1']);
is(scalar @$k, 6, 'voip inet via wan1: 3 flows x (in + out)');
ok((grep { $_ eq '6b086dc200000841' } @$k) && (grep { $_ eq '6b086dc200000842' } @$k), '... both states of a flow');
($k) = states_to_kill($st, class_rules($r, 'pbr_nh4_saas'), ['100.64.2.1']);
is_deeply($k, ['6b086dc200000846', '6b086dc200000845'], 'saas via wan2: out state, then in state');
($k) = states_to_kill($st, class_rules($r, 'pbr_nh4_voip'), ['100.64.2.1']);
is_deeply($k, [], 'nothing of voip routed to wan2');

# main rule 6 (the include's voip inet6 rule) is not anchor 2's rule 6 (voip inet)
my $s2 = parse_states(<<'X');
all udp 192.0.2.1:5060 {100.64.1.1} <- 10.10.0.10:40000       SINGLE:MULTIPLE
   age 00:00:00, expires in 00:00:30, 1:1 pkts, 29:41 bytes, rule 6
   id: 00000000000000b1 creatorid: 7940a1cc
X
is_deeply((states_to_kill($s2, class_rules($r, 'pbr_nh4_voip'), ['100.64.1.1']))[0], [], 'main rule 6 (voip inet6) is not anchor rule 2:6');
is_deeply((states_to_kill($s2, class_rules($r, 'pbr_nh6_voip'), ['100.64.1.1']))[0], ['00000000000000b1'], 'main rule 6 is the include\'s voip inet6 rule');

# nested anchors: an inner anchor rule numbered like an outer one shares the key; the key
# counts only if every rule under it routes to the table
$r = parse_rules(<<'X');
@0 pass all
@1 anchor "a" all {
@0 pass in route-to <pbr_nh4_voip:1> round-robin
@1 anchor "a/b" all {
@0 pass in
}
}
@2 anchor "c" all {
@0 pass in route-to <pbr_nh4_voip:1> round-robin
}
X
is_deeply(class_rules($r, 'pbr_nh4_voip'), ['2:0'], 'nested: shared key 1:0 not counted, 2:0 counted');
is($r->{2}, 'anchor "c" all {', 'braces closed');

done_testing;
