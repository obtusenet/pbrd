# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Facts;
# Parsers for OpenBSD command output. Pure functions: text in, data out, so they can be
# tested anywhere. pbrctl runs the commands and passes the text in.
use v5.36;
use Exporter 'import';
our @EXPORT_OK = qw(parse_ifconfig parse_routes default_gateways self_addrs uplink_state);

# ifconfig -A  ->  { ifname => { rdomain, flags => {UP=>1,...}, status, inet => [..],
#                                inet6 => [ { addr, scoped, flags => {autoconf=>1,...} } ] } }
sub parse_ifconfig ($text) {
	my (%if, $cur);
	for my $l (split /\n/, $text) {
		if ($l =~ /\A(\S+): flags=[0-9a-f]+<([^>]*)>(.*)\z/) {
			my ($name, $flags, $rest) = ($1, $2, $3);
			$cur = $if{$name} = {
				name => $name, flags => { map { $_ => 1 } split /,/, $flags },
				rdomain => ($rest =~ /\brdomain (\d+)/ ? 0 + $1 : 0),
				status => undef, inet => [], bcast => [], inet6 => [],
			};
			next;
		}
		next unless $cur;
		if ($l =~ /\A\s+status: (.+?)\s*\z/) {
			$cur->{status} = $1;
		} elsif ($l =~ /\A\s+inet (\d+\.\d+\.\d+\.\d+)\b(.*)\z/) {
			push @{$cur->{inet}}, $1;
			push @{$cur->{bcast}}, $1 if $2 =~ /\bbroadcast (\d+\.\d+\.\d+\.\d+)/;
		} elsif ($l =~ /\A\s+inet6 (\S+)(.*)\z/) {
			my ($a, $rest) = ($1, $2);
			(my $bare = $a) =~ s/%.*//;
			my %f = map { $_ => 1 } grep { /\A(autoconf|temporary|deprecated|tentative|duplicated|detached)\z/ } split ' ', $rest;
			push @{$cur->{inet6}}, { addr => $bare, scoped => $a, flags => \%f,
				linklocal => ($bare =~ /\Afe[89ab]/i ? 1 : 0) };
		}
	}
	return \%if;
}

# route -n show -inet|-inet6  ->  [ { dest, gw, flags, prio, iface } ]
sub parse_routes ($text) {
	my @r;
	for my $l (split /\n/, $text) {
		my @f = split ' ', $l;
		next unless @f >= 8 && $f[2] =~ /\A[A-Za-z0-9]+\z/ && $f[6] =~ /\A\d+\z/;
		push @r, { dest => $f[0], gw => $f[1], flags => $f[2], prio => 0 + $f[6], iface => $f[7] };
	}
	return \@r;
}

# best (lowest priority) default gateway per interface: { ifname => gw }
sub default_gateways ($routes) {
	my %gw;
	for my $r (sort { $a->{prio} <=> $b->{prio} } @$routes) {
		next unless $r->{dest} eq 'default' && $r->{flags} =~ /G/ && $r->{flags} !~ /R|B/;
		$gw{$r->{iface}} //= $r->{gw};
	}
	return \%gw;
}

# every address (and IPv4 broadcast address) of every interface in routing domain $rd
sub self_addrs ($ifs, $rd) {
	my %a = (inet => [], bcast => [], inet6 => []);
	for my $i (sort keys %$ifs) {
		next unless $ifs->{$i}{rdomain} == $rd;
		push @{$a{inet}}, @{$ifs->{$i}{inet}};
		push @{$a{bcast}}, @{$ifs->{$i}{bcast}};
		push @{$a{inet6}}, map { $_->{addr} } @{$ifs->{$i}{inet6}};
	}
	return \%a;
}

# the facts pbrctl decides on, per uplink:
#   { link => 0|1, addr4 => [..], addr6 => [global, usable], nat6 => addr|undef,
#     gw => { inet => .., inet6 => .. } }
sub uplink_state ($u, $ifs, $gw4, $gw6) {
	my $i = $ifs->{$u->{interface}};
	my %s = (exists => $i ? 1 : 0, link => 0, addr4 => [], addr6 => [], nat6 => undef, gw => {});
	return \%s unless $i;
	my $st = $i->{status};
	$s{link} = ($i->{flags}{UP} && $i->{flags}{RUNNING} && (!defined $st || $st eq 'active')) ? 1 : 0;
	$s{addr4} = [@{$i->{inet}}];
	# usable global IPv6 addresses: not link-local, not deprecated/tentative/duplicated/detached
	my @g6 = grep {
		my $f = $_->{flags};
		!$_->{linklocal} && !($f->{deprecated} || $f->{tentative} || $f->{duplicated} || $f->{detached})
	} @{$i->{inet6}};
	$s{addr6} = [map { $_->{addr} } @g6];
	my ($stable) = grep { !$_->{flags}{temporary} } @g6;
	$s{nat6} = $stable ? $stable->{addr} : (@g6 ? $g6[0]{addr} : undef);
	$s{gw}{inet} = $gw4->{$u->{interface}} if defined $gw4->{$u->{interface}};
	$s{gw}{inet6} = $gw6->{$u->{interface}} if defined $gw6->{$u->{interface}};
	return \%s;
}

1;
