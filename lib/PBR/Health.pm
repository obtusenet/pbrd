# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Health;
# Uplink health, pure parts (D16-D18): conditions, probe output parsers, per-cycle records,
# sliding-window metrics, interface counters and condition hysteresis. No commands run here.
use v5.36;
use POSIX qw(ceil);
use Exporter 'import';
our @EXPORT_OK = qw(parse_cond cond_text cond_eval cond_metrics cond_needs
    parse_ping_summary parse_ping_ttls parse_ping_times parse_fping_line parse_netstat_link
    record_new record_add record_merge window_metrics best_metrics ttl_hops);

# -- conditions: "loss<5%" "rtt<80ms" "jitter<=20ms" "util<80%" "errors<10/s" ----------
# probe metrics are per address family; interface metrics are per uplink
my %METRIC = (
	loss   => { unit => '%',  kind => 'probe' },
	rtt    => { unit => 'ms', kind => 'probe' },
	jitter => { unit => 'ms', kind => 'probe' },
	util   => { unit => '%',  kind => 'iface' },
	errors => { unit => '/s', kind => 'iface' },
);

sub parse_cond ($t) {
	my ($m, $op, $v, $u) = $t =~ m{\A([a-z]+)(<=?)(\d+(?:\.\d+)?)(%|ms|s|/s)?\z}
	    or die "bad condition '$t' (e.g. loss<5% rtt<80ms jitter<20ms util<80% errors<10/s)\n";
	my $d = $METRIC{$m} or die "unknown metric '$m' in '$t' (loss rtt jitter util errors)\n";
	$u //= $d->{unit};
	if ($d->{unit} eq 'ms') {
		$u eq 'ms' || $u eq 's' or die "'$t': $m takes ms or s\n";
		$v *= 1000 if $u eq 's';
	} else {
		$u eq $d->{unit} or die "'$t': $m takes $d->{unit}\n";
	}
	return { metric => $m, op => $op, value => 0 + $v, kind => $d->{kind}, text => $t };
}

sub cond_text ($c) { $c->{text} }

# 1 pass, 0 fail, undef unknown (no data)
sub cond_eval ($c, $metrics) {
	my $x = $metrics->{$c->{metric}};
	return undef unless defined $x;
	return $c->{op} eq '<' ? ($x < $c->{value} ? 1 : 0) : ($x <= $c->{value} ? 1 : 0);
}

sub cond_needs ($c) { $c->{kind} }

# -- probe records: { sent, recv, sum, rtts => [ each reply's rtt ], ttl => { ttl => count } }
# (rtt in ms). rtts in reply order; jitter is computed from them (D28)
sub record_new () { { sent => 0, recv => 0, sum => 0, rtts => [], ttl => {} } }

sub record_add ($r, $rtt, $ttl = undef) {   # one probe: rtt in ms, or undef for a timeout
	$r->{sent}++;
	return unless defined $rtt;
	$r->{recv}++;
	$r->{sum} += $rtt;
	push @{$r->{rtts}}, $rtt;
	$r->{ttl}{$ttl}++ if defined $ttl;
}

sub record_merge ($r, $o) {
	$r->{$_} += $o->{$_} for qw(sent recv sum);
	push @{$r->{rtts}}, @{$o->{rtts} // []};
	$r->{ttl}{$_} += $o->{ttl}{$_} for keys %{$o->{ttl} // {}};
}

# ping/ping6 output -> record, or undef if there is no "transmitted" line: sent and recv
# from the summary, the rtts from the reply lines (pbrd runs ping without -q, D27)
sub parse_ping_summary ($text) {
	my ($sent, $recv) = $text =~ /(\d+) packets transmitted, (\d+) packets received/ or return undef;
	my %r = (sent => 0 + $sent, recv => 0 + $recv, sum => 0, rtts => [], ttl => {});
	if ($recv && $text =~ m{round-trip min/avg/max/std-dev = [\d.]+/([\d.]+)/}) {
		$r{sum} = $recv * $1;
	}
	$r{rtts} = parse_ping_times($text);
	return \%r;
}

# ping/ping6 reply lines -> [ rtt ms, ... ] in order; duplicates (DUP!) left out
sub parse_ping_times ($text) {
	return [map { 0 + $_ } $text =~ /^\d+ bytes from .*? time=([\d.]+) ms$/mg];
}

# ping/ping6 reply lines -> { ttl => count }: "ttl=63" (ping), "hlim=63" (ping6)
sub parse_ping_ttls ($text) {
	my %t;
	$t{$1}++ while $text =~ /^\d+ bytes from .*? (?:ttl|hlim)=(\d+) /mg;
	return \%t;
}

# fping -l --print-ttl per-packet line -> (target, rtt-ms | undef, ttl | undef), or ()
# for other lines; fping 5.5 prints the IPv6 hop limit as "TTL" too
#   192.0.2.1  : [0], 64 bytes, 0.424 ms (0.424 avg, 0% loss) (TTL 63)
#   192.0.2.99 : [0], timed out (NaN avg, 100% loss)
sub parse_fping_line ($l) {
	if ($l =~ /\A(\S+)\s+: \[\d+\], \d+ bytes, ([\d.]+) ms\b/) {
		my ($t, $rtt) = ($1, 0 + $2);
		return ($t, $rtt, $l =~ /\(TTL (\d+)\)\s*\z/ ? 0 + $1 : undef);
	}
	return ($1, undef, undef) if $l =~ /\A(\S+)\s+: \[\d+\], timed out\b/;
	return ();
}

# hops on the return path, guessed: a reply's initial TTL is 64, 128 or 255 (D27)
sub ttl_hops ($ttl) {
	for my $i (64, 128, 255) { return $i - $ttl if $ttl <= $i }
	return undef;
}

# -- metrics over a window of records ------------------------------------------------
# jitter (D28): PDV, the <pct>th percentile of the rtts minus their minimum (RFC 5481
# §4.2), nearest rank; unknown below this many replies
our $JITTER_MIN_N = 20;

sub pdv ($pct, @rtts) {
	return undef if @rtts < $JITTER_MIN_N;
	my @s = sort { $a <=> $b } @rtts;
	my $i = ceil($pct / 100 * @s) - 1;
	$i = 0 if $i < 0;
	return $s[$i] - $s[0];
}

# { loss %, rtt ms (mean), jitter ms (pdv), sent }: loss undef without probes, rtt without
# replies, jitter with fewer than $JITTER_MIN_N replies
sub window_metrics ($pct, @recs) {
	my $t = record_new();
	record_merge($t, $_) for @recs;
	my %m = (sent => $t->{sent});
	return \%m unless $t->{sent};
	$m{loss} = 100 * (1 - $t->{recv} / $t->{sent});
	if ($t->{recv}) {
		$m{rtt} = $t->{sum} / $t->{recv};
		my $j = pdv($pct, @{$t->{rtts}});
		$m{jitter} = $j if defined $j;
	}
	return \%m;
}

# best target: lowest loss, then lowest rtt. ($target => metrics) -> ($target, metrics)
sub best_metrics (%by) {
	my @t = sort {
		($by{$a}{loss} // 101) <=> ($by{$b}{loss} // 101)
		    || ($by{$a}{rtt} // 9e9) <=> ($by{$b}{rtt} // 9e9) || $a cmp $b
	} grep { defined $by{$_}{loss} } keys %by;
	return @t ? ($t[0], $by{$t[0]}) : (undef, {});
}

# -- interface counters: netstat -i -n and netstat -i -b -n, <Link> rows ----------------
# -> { ifname => { ipkts, ifail, opkts, ofail } } or { ifname => { ibytes, obytes } }
sub parse_netstat_link ($text) {
	my %r;
	my @h;
	for my $l (split /\n/, $text) {
		my @f = split ' ', $l;
		if (@f && $f[0] eq 'Name') { @h = map { lc } @f; next }
		next unless @h && @f >= 3 && $f[2] eq '<Link>';
		# the Address column may be empty (lo0, pflog0): count the counters from the right
		my @cnt = grep { $h[$_] =~ /\A(ipkts|ifail|opkts|ofail|ibytes|obytes|idrop|odrop|colls)\z/ } 0 .. $#h;
		my $off = @f - @h;
		my %v;
		for my $i (@cnt) {
			my $x = $f[$i + $off];
			$v{$h[$i]} = 0 + $x if defined $x && $x =~ /\A\d+\z/;
		}
		$r{$f[0]} = \%v;
	}
	return \%r;
}

# -- hysteresis per key: fails after $down failing cycles, passes after $up passing -----
package PBR::Health::Hyst {
	sub new ($class, $down, $up) { bless { down => $down, up => $up, s => {} }, $class }

	# feed one cycle's result (1, 0, undef = unknown: counts as neither); returns state 1/0
	sub feed ($self, $key, $r) {
		my $s = $self->{s}{$key} //= { ok => 1, n => 0 };
		return $s->{ok} unless defined $r;
		if ($r == $s->{ok}) { $s->{n} = 0; return $s->{ok} }
		$s->{n}++;
		if ($s->{n} >= ($s->{ok} ? $self->{down} : $self->{up})) { $s->{ok} = $r; $s->{n} = 0 }
		return $s->{ok};
	}

	sub state ($self, $key) { $self->{s}{$key} ? $self->{s}{$key}{ok} : 1 }
	sub pending ($self, $key) { $self->{s}{$key} ? $self->{s}{$key}{n} : 0 }
}

# -- return-path TTL per key (D27): reported, never decided on ------------------------
# Each cycle's replies give a mode TTL (the most frequent; a tie keeps the current value,
# else the lowest). The first one is taken as it is; a different one replaces it once it
# has been the mode for <after> cycles in a row. Cycles without replies count as neither.
package PBR::Health::TTL {
	sub new ($class, $after) { bless { after => $after, s => {} }, $class }

	sub mode ($counts, $cur = undef) {
		my @t = sort { $counts->{$b} <=> $counts->{$a} || $a <=> $b } grep { $counts->{$_} } keys %$counts;
		return undef unless @t;
		return 0 + $cur if defined $cur && $counts->{$cur} && $counts->{$cur} == $counts->{$t[0]};
		return 0 + $t[0];
	}

	# -> [old, new] when the accepted TTL changes, else undef
	sub feed ($self, $key, $counts, $now) {
		my $s = $self->{s}{$key} //= { changes => 0 };
		my $m = mode($counts // {}, $s->{ttl});
		return undef unless defined $m;
		$s->{seen} = { %$counts };
		if (!defined $s->{ttl}) { $s->{ttl} = $m; return undef }
		if ($m == $s->{ttl}) { delete @$s{qw(cand n)}; return undef }
		if (($s->{cand} // -1) == $m) { $s->{n}++ } else { @$s{qw(cand n)} = ($m, 1) }
		return undef if $s->{n} < $self->{after};
		my $old = $s->{ttl};
		@$s{qw(was ttl at)} = ($old, $m, $now);
		$s->{changes}++;
		delete @$s{qw(cand n)};
		return [$old, $m];
	}

	# { ttl, seen => { ttl => n } (last cycle), changes, at, was, cand, n } or undef
	sub get ($self, $key) { $self->{s}{$key} }
	sub keep ($self, @keys) { my %k = map { $_ => 1 } @keys; delete $self->{s}{$_} for grep { !$k{$_} } keys %{$self->{s}} }
}

1;
