# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Facts qw(parse_ifconfig parse_routes default_gateways self_addrs uplink_state);

sub slurp ($f) { open(my $h, '<', "$FindBin::Bin/data/$f") or die "$f: $!"; local $/; <$h> }

# captured from the lab firewall (OpenBSD 8.0) on 2026-11-25
my $ifs = parse_ifconfig(slurp('ifconfig-A.txt'));
is($ifs->{vio0}{rdomain}, 9, 'vio0 in rdomain 9');
is($ifs->{vio1}{rdomain}, 0, 'vio1 in rdomain 0');
ok($ifs->{vio1}{flags}{UP} && $ifs->{vio1}{flags}{RUNNING}, 'vio1 UP RUNNING');
is($ifs->{vio1}{status}, 'active', 'vio1 status');
is_deeply($ifs->{vio1}{inet}, ['100.64.1.184'], 'vio1 inet');
my ($ll) = grep { $_->{linklocal} } @{$ifs->{vio1}{inet6}};
is($ll->{addr}, 'fe80::5054:ff:fe00:fb01', 'link-local without scope');
is($ll->{scoped}, 'fe80::5054:ff:fe00:fb01%vio1', 'scoped form kept');

my $r4 = parse_routes(slurp('route-inet.txt'));
my $r6 = parse_routes(slurp('route-inet6.txt'));
my $gw4 = default_gateways($r4);
my $gw6 = default_gateways($r6);
is($gw4->{vio1}, '100.64.1.1', 'v4 gateway vio1');
is($gw4->{vio2}, '100.64.2.1', 'v4 gateway vio2');
like($gw6->{vio1}, qr/\Afe80::.*%vio1\z/, 'v6 gateway vio1 is scoped link-local');
ok(!exists $gw4->{lo0}, 'no gateway for lo0');

my $self = self_addrs($ifs, 0);
ok((grep { $_ eq '10.10.0.1' } @{$self->{inet}}), 'self has LAN address');
ok(!(grep { $_ eq '10.254.254.2' } @{$self->{inet}}), 'self excludes rdomain 9');
ok((grep { $_ eq '10.10.0.255' } @{$self->{bcast}}), 'self has LAN broadcast');
ok((grep { $_ eq 'fdc8:7b10:9a4e:10::1' } @{$self->{inet6}}), 'self has LAN v6');

my $s = uplink_state({ name => 'wan1', interface => 'vio1' }, $ifs, $gw4, $gw6);
is($s->{link}, 1, 'wan1 link up');
is_deeply($s->{addr4}, ['100.64.1.184'], 'wan1 addr4');
is($s->{nat6}, '3fff:1:0:ffff:1024:d9d7:7d9b:1985', 'wan1 nat6 is the stable global');
is($s->{gw}{inet}, '100.64.1.1', 'wan1 gw4');

my $missing = uplink_state({ name => 'x', interface => 'vio9' }, $ifs, $gw4, $gw6);
is($missing->{exists}, 0, 'missing interface');

# temporary/deprecated handling and link down
my $txt = <<'EOF';
em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	status: no carrier
	inet6 fe80::1%em0 prefixlen 64 scopeid 0x1
	inet6 2001:db8::aaaa prefixlen 64 autoconf temporary pltime 10 vltime 20
	inet6 2001:db8::bbbb prefixlen 64 autoconf deprecated pltime 0 vltime 20
	inet6 2001:db8::cccc prefixlen 64 autoconf pltime 10 vltime 20
EOF
my $i2 = parse_ifconfig($txt);
my $s2 = uplink_state({ name => 'a', interface => 'em0' }, $i2, {}, {});
is($s2->{link}, 0, 'no carrier = link down');
is_deeply($s2->{addr6}, ['2001:db8::aaaa', '2001:db8::cccc'], 'deprecated excluded');
is($s2->{nat6}, '2001:db8::cccc', 'nat6 prefers non-temporary');

done_testing;
