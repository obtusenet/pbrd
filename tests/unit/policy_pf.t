# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../../lib";
use PBR::Config qw(parse_file);
use PBR::Policy qw(decide);
use PBR::PF qw(generate_include t_class t_hop @NEVER_STEER);

my $cfg = parse_file("$FindBin::Bin/data/pbr.conf");
my $up = sub ($gw4, $gw6, $link = 1) {
	{ exists => 1, link => $link, gw => { (defined $gw4 ? (inet => $gw4) : ()), (defined $gw6 ? (inet6 => $gw6) : ()) } }
};

my $d = decide($cfg, { wan1 => $up->('100.64.1.1', 'fe80::1%vio1'), wan2 => $up->('100.64.2.1', 'fe80::2%vio2') });
is_deeply($d->{voip}{inet}{members}, ['wan1'], 'voip failover -> wan1');
is_deeply($d->{saas}{inet6}{members}, ['wan2'], 'saas failover -> wan2');
is_deeply($d->{bulk}{inet}{members}, ['wan1', 'wan2'], 'bulk balance -> both');

$d = decide($cfg, { wan1 => $up->('100.64.1.1', 'fe80::1%vio1', 0), wan2 => $up->('100.64.2.1', 'fe80::2%vio2') });
is_deeply($d->{voip}{inet}{members}, ['wan2'], 'wan1 link down: voip -> wan2');
is_deeply($d->{bulk}{inet}{members}, ['wan2'], 'wan1 link down: bulk -> wan2 only');

$d = decide($cfg, { wan1 => $up->('100.64.1.1', undef), wan2 => $up->('100.64.2.1', undef) });
like($d->{default}{inet6}{reason}, qr{\Ano eligible uplink; fallback; wan1: no inet6 gateway, wan2: no inet6 gateway\z}, 'no v6 gateways: fallback, reasons');
is_deeply($d->{default}{inet6}{members}, ['wan1', 'wan2'], 'fallback keeps table non-empty');

my $inc = generate_include($cfg, 'lab/pbr.conf');
like($inc, qr/^table <pbr_hop4_wan1> persist$/m, 'uplink hop table v4');
like($inc, qr/^table <pbr_hop6_wan2> persist$/m, 'uplink hop table v6');
like($inc, qr/^table <pbr_nh6_saas> persist$/m, 'class table');
like($inc, qr/^table <pbr_nat6_wan1> persist$/m, 'nat6 table');
like($inc, qr/^pass in on \{ vio3 \} inet\s+to ! <pbr_local> tagged saas route-to <pbr_nh4_saas>$/m,
    'failover steering rule, no pool option');
like($inc, qr/^pass in on \{ vio3 \} inet6 to ! <pbr_local> tagged bulk route-to <pbr_nh6_bulk> round-robin$/m,
    'balance steering rule with pool');
like($inc, qr/^pass out on ! vio1 inet\s+from <pbr_addr4_wan1> to ! <pbr_local> route-to <pbr_hop4_wan1>$/m,
    'local-source rule v4');
like($inc, qr/^pass out on ! vio2 inet6 from <pbr_addr6_wan2> to ! <pbr_local> route-to <pbr_hop6_wan2>$/m,
    'local-source rule v6');
unlike($inc, qr/^(block|match)/m, 'include only has pass rules');
unlike($inc, qr/^\w+ = /m, 'no macros');
is(t_class('voip', 'inet6'), 'pbr_nh6_voip', 'class table name');
is(t_hop('wan1', 'inet'), 'pbr_hop4_wan1', 'hop table name');
ok((grep { $_ eq 'ff00::/8' } @NEVER_STEER) && (grep { $_ eq 'fe80::/10' } @NEVER_STEER),
    'multicast and link-local are never steered (neighbour discovery)');

done_testing;
