# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Config qw(parse_string parse_file handle_addr nexthop_mode);

my $base = <<'EOF';
steer-on vio3
nexthop inet  100.127.255.0/24
nexthop inet6 fdc8:7b10:9a4e:ff00::/64
uplink wan1 { interface vio1 }
uplink wan2 {
	interface vio2   # trailing comment
	weight 3
	capacity 100M
	probe 192.0.2.2 3fff:f:1::2
}
class default {
	tag pbr_default
	uplinks wan1 wan2
}
EOF

my $c = parse_string($base);
is($c->{rtable}, 0, 'default rtable');
is_deeply($c->{steer_on}, ['vio3'], 'steer-on');
is(scalar @{$c->{uplinks}}, 2, 'two uplinks');
is($c->{uplink}{wan2}{handle}, 2, 'handle from position');
is($c->{uplink}{wan2}{weight}, 3, 'weight');
is($c->{uplink}{wan2}{capacity}, 100e6, 'capacity M');
is_deeply($c->{uplink}{wan2}{probe}, ['192.0.2.2', '3fff:f:1::2'], 'probes');
is($c->{class}{default}{tag}, 'pbr_default', 'explicit tag');
is($c->{class}{default}{mode}, 'failover', 'default mode');
is_deeply($c->{class}{default}{family}, ['inet', 'inet6'], 'default family');
is($c->{pf_include}, '/etc/pf.pbr.conf', 'default include path');

is(handle_addr($c, 'inet', 1), '100.127.255.1', 'v4 handle 1');
is(nexthop_mode($c, 'inet'), 'handle', 'v4 handle mode when a prefix is given');
is(handle_addr($c, 'inet6', 2), 'fdc8:7b10:9a4e:ff00::2', 'v6 handle 2');

my $gwc = parse_string($base =~ s/nexthop inet  100.127.255.0\/24\n//r);
is(nexthop_mode($gwc, 'inet'), 'gateway', 'v4 defaults to gateway mode');
is(nexthop_mode($gwc, 'inet6'), 'handle', 'v6 handle mode');
eval { handle_addr($gwc, 'inet', 1) };
like($@, qr/not a handle prefix/, 'no handles in gateway mode');

my $lab = parse_file("$FindBin::Bin/data/pbr.conf");
is(nexthop_mode($lab, 'inet'), 'gateway', 'lab: v4 gateway');
is(scalar @{$lab->{classes}}, 5, 'lab config parses');
is($lab->{class}{bulk}{mode}, 'balance', 'lab bulk balance');
my $sample = parse_file("$FindBin::Bin/../../etc/pbr.conf.sample");
ok($sample->{class}{bulk}{sticky}, 'sample parses, sticky-address');

# continuation lines
my $cont = parse_string($base =~ s/steer-on vio3/steer-on vio3 \\\n  vio4/r);
is_deeply($cont->{steer_on}, ['vio3', 'vio4'], 'line continuation');

# errors: [ description, text transform, expected message ]
my @bad = (
	['interface name', sub { $_[0] =~ s/interface vio1/interface vio1;pass/r }, qr/bad interface name 'vio1;pass'/],
	['steer-on name', sub { $_[0] =~ s/steer-on vio3/steer-on vio3 }/r }, qr/bad interface name '}'|syntax|unexpected/],
	['pf-include relative', sub { "pf-include pf.pbr.conf\n" . $_[0] }, qr/pf-include must be an absolute path/],
	['pf-include dotdot', sub { "pf-include /etc/../tmp/x\n" . $_[0] }, qr/pf-include must be an absolute path/],
	['unknown keyword', sub { "bogus 1\n" . $_[0] }, qr/:1: unknown keyword 'bogus'/],
	['missing brace', sub { $_[0] . "class x {\n uplinks wan1\n" }, qr/missing '\}'/],
	['stray brace', sub { $_[0] . "}\n" }, qr/unexpected '\}'/],
	['unknown uplink in class', sub { $_[0] =~ s/uplinks wan1 wan2/uplinks wan1 wan9/r }, qr/unknown uplink 'wan9'/],
	['duplicate uplink', sub { $_[0] . "uplink wan1 { interface vio7 }\n" }, qr/duplicate uplink 'wan1'/],
	['interface reused', sub { $_[0] . "uplink wan3 { interface vio1 }\n" }, qr/vio1 used by two uplinks/],
	['steer-on is uplink', sub { $_[0] =~ s/steer-on vio3/steer-on vio1/r }, qr/both an uplink and a steer-on/],
	['no steer-on', sub { $_[0] =~ s/steer-on vio3\n//r }, qr/no 'steer-on'/],
	['bad mode', sub { $_[0] =~ s/tag pbr_default/tag pbr_default\n mode fastest/r }, qr/unknown mode 'fastest'/],
	['best-path needs probes', sub { $_[0] =~ s/tag pbr_default/tag pbr_default\n mode best-path/r }, qr/best-path but has no inet probe target/],
	['probe only for best-path', sub { $_[0] =~ s/tag pbr_default/tag pbr_default\n probe 192.0.2.9/r }, qr/used only by mode best-path/],
	['bad pool', sub { $_[0] =~ s/tag pbr_default/tag pbr_default\n pool fair/r }, qr/unknown pool type 'fair'/],
	['missing nexthop for family', sub { $_[0] =~ s/nexthop inet6 .*\n//r }, qr/no 'nexthop inet6' prefix/],
	['bad probe', sub { $_[0] =~ s/probe 192.0.2.2/probe example.com/r }, qr/probe target 'example.com'/],
	['bad name', sub { $_[0] =~ s/uplink wan1/uplink Wan-1/r }, qr/bad uplink name 'Wan-1'/],
	['name starts with digit', sub { $_[0] . "class 1voip {\n uplinks wan1\n}\n" }, qr/bad class name '1voip'/],
	['handle does not fit', sub { $_[0] =~ s/uplink wan1 \{ interface vio1 \}/uplink wan1 {\n interface vio1\n handle 300\n}/r }, qr/handle 300 does not fit/],
	['v6 gateway mode refused', sub { $_[0] =~ s/nexthop inet6 \S+/nexthop inet6 gateway/r }, qr/IPv6 gateways are link-local/],
	['duplicate tag', sub { $_[0] . "class other {\n tag pbr_default\n uplinks wan1\n}\n" }, qr/tag 'pbr_default' used by classes/],
);
for my $b (@bad) {
	my ($what, $f, $re) = @$b;
	eval { parse_string($f->($base)) };
	like($@, $re, "error: $what");
}

# Names may use upper case (pf tags and tables are case-sensitive).
{
	my $t = $base =~ s/\bwan1\b/Fiber_A/gr;
	$t .= "class VoIP {\n uplinks Fiber_A\n}\n";
	my $c = eval { parse_string($t) };
	is($@, '', 'upper-case uplink and class names accepted');
	ok($c && (grep { $_->{name} eq 'VoIP' && $_->{tag} eq 'VoIP' } @{$c->{classes}}), 'class VoIP tags VoIP');
}

# jitter-percentile (D28)
is($c->{health}{jitter_pct}, 95, 'jitter-percentile default 95');
is(parse_string("health {\n jitter-percentile 99.5\n}\n" . $base)->{health}{jitter_pct}, 99.5, 'jitter-percentile 99.5');
is(parse_string("health {\n jitter-percentile 100\n}\n" . $base)->{health}{jitter_pct}, 100, 'jitter-percentile 100');
for my $v ('49', '101', 'p95', '95%') {
	eval { parse_string("health {\n jitter-percentile $v\n}\n" . $base) };
	like($@, qr/:2: jitter-percentile must be 50-100/, "jitter-percentile $v rejected");
}

done_testing;
