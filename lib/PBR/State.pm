# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
# pbrd's state file (/var/db/pbr/state, D29): its format, read into a structure that
# "pbrctl show" prints as text or JSON. pbrd(8) STATE FILE documents the lines.
package PBR::State;
use v5.36;
use Exporter 'import';
our @EXPORT_OK = qw(parse_state);

our $FORMAT = 1;   # the format pbrd writes; see the compatibility rule in pbrd(8)

# '-' is unknown; numbers become numbers (JSON), anything else stays a string
sub _v ($v) {
	return undef if !defined $v || $v eq '-';
	return $v =~ /\A-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?\z/ ? 0 + $v : $v;
}

# "key value key value ..." -> { key => value }; dashes in keys become underscores.
# Fields a reader does not know are kept and ignored by the callers.
sub _kv ($s) {
	my @w = split ' ', $s;
	my %h;
	while (@w >= 2) {
		my ($k, $v) = splice(@w, 0, 2);
		$h{$k =~ tr/-/_/r} = _v($v);
	}
	return \%h;
}

sub _metric ($h) { return { map { $_ => $h->{$_} } qw(loss rtt jitter sent) } }

# text of the state file -> {
#   format (0 before format 1), pid, time, health => { engine, interval, ... },
#   uplinks => [ { name, link, held_until, gw4, gw6, iface => {...} | undef,
#                  probe => { af => { best, loss, rtt, jitter, sent, targets => [...],
#                                     conditions => [ { condition, pass } ] } },
#                  ttl => [ { af, target, ttl, changes, changed_at, was, seen => {} } ] } ],
#   uplink => { name => the same hash }, paths => [ { class, af, uplink, metrics } ],
#   classes => { class => { af => { members => [], reason } } } }
# Lines of kinds it does not know are skipped.
sub parse_state ($text) {
	my %s = (format => 0, uplinks => [], uplink => {}, paths => [], classes => {});
	my $up = sub ($n) {
		$s{uplink}{$n} //= do {
			my $u = { name => $n, iface => undef, probe => {}, ttl => [] };
			push @{$s{uplinks}}, $u;
			$u;
		};
	};
	for (split /\n/, $text) {
		next if /\A\s*(?:#|\z)/;
		my ($kind, $rest) = split(' ', $_, 2);
		$rest //= '';
		if ($kind eq 'format' || $kind eq 'pid' || $kind eq 'time') {
			($s{$kind}) = map { _v($_) } split ' ', $rest;
		} elsif ($kind eq 'health') {
			$s{health} = _kv($rest);
		} elsif ($kind eq 'uplink') {
			my ($n, $r) = split(' ', $rest, 2);
			my $h = _kv($r // '');
			my $u = $up->($n);
			$u->{$_} = $h->{$_} for qw(link held_until gw4 gw6);
		} elsif ($kind eq 'iface') {
			my ($n, $r) = split(' ', $rest, 2);
			my $h = _kv($r // '');
			$up->($n)->{iface} = { in_bps => $h->{in}, out_bps => $h->{out}, util => $h->{util}, errors => $h->{errors} };
		} elsif ($kind eq 'probe') {
			my ($n, $af, $r) = split(' ', $rest, 3);
			my $h = _kv($r // '');
			my $p = $up->($n)->{probe}{$af} //= { targets => [], conditions => [] };
			%$p = (%$p, best => $h->{best}, %{_metric($h)});
		} elsif ($kind eq 'target') {
			my ($n, $af, $t, $r) = split(' ', $rest, 4);
			my $p = $up->($n)->{probe}{$af} //= { targets => [], conditions => [] };
			push @{$p->{targets}}, { target => $t, %{_metric(_kv($r // ''))} };
		} elsif ($kind eq 'cond') {
			my ($n, $af, $c, $r) = split(' ', $rest, 4);
			my $p = $up->($n)->{probe}{$af} //= { targets => [], conditions => [] };
			push @{$p->{conditions}}, { condition => $c, pass => ($r // '') =~ /\Apass\b/ ? 1 : 0 };
		} elsif ($kind eq 'ttl') {
			my ($n, $af, $t, $v, $r) = split(' ', $rest, 5);
			my $h = _kv($r // '');
			my %seen;
			for (split /,/, $h->{seen} // '') { my ($k, $c) = split /:/; $seen{$k} = 0 + $c if defined $c }
			push @{$up->($n)->{ttl}}, { af => $af, target => $t, ttl => _v($v), changes => $h->{changes},
			    changed_at => $h->{at} || undef, was => $h->{was}, seen => \%seen };
		} elsif ($kind eq 'path') {
			my ($c, $af, $n, $r) = split(' ', $rest, 4);
			push @{$s{paths}}, { class => $c, af => $af, uplink => $n, %{_metric(_kv($r // ''))} };
		} elsif ($kind eq 'class') {
			my ($head, $reason) = split(/ : /, $rest, 2);
			my ($c, $af, $m) = split ' ', $head // '';
			next unless defined $af;
			$s{classes}{$c}{$af} = { members => [grep { $_ ne '-' } split /,/, $m // ''], reason => $reason // '' };
		}
	}
	return \%s;
}

1;
