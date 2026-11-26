# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Health;
# Uplink health, pure parts (D16-D18): conditions, probe output parsers, per-cycle records,
# sliding-window metrics, interface counters and condition hysteresis. No commands run here.
use v5.36;
use Exporter 'import';
our @EXPORT_OK = qw(parse_cond cond_text cond_eval cond_metrics cond_needs
    parse_ping_summary parse_fping_line parse_netstat_link
    record_new record_add record_merge window_metrics best_metrics);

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

# -- probe records: { sent, recv, sum, sumsq } (rtt in ms) ----------------------------
sub record_new () { { sent => 0, recv => 0, sum => 0, sumsq => 0 } }

sub record_add ($r, $rtt) {   # one probe: rtt in ms, or undef for a timeout
	$r->{sent}++;
	return unless defined $rtt;
	$r->{recv}++;
	$r->{sum} += $rtt;
	$r->{sumsq} += $rtt * $rtt;
}

sub record_merge ($r, $o) { $r->{$_} += $o->{$_} for qw(sent recv sum sumsq) }

# ping/ping6 -q summary -> record, or undef if there is no "transmitted" line.
# OpenBSD ping's std-dev is the population deviation: sumsq = n * (sd^2 + avg^2)
sub parse_ping_summary ($text) {
	my ($sent, $recv) = $text =~ /(\d+) packets transmitted, (\d+) packets received/ or return undef;
	my %r = (sent => 0 + $sent, recv => 0 + $recv, sum => 0, sumsq => 0);
	if ($recv && $text =~ m{round-trip min/avg/max/std-dev = [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms}) {
		$r{sum} = $recv * $1;
		$r{sumsq} = $recv * ($2 * $2 + $1 * $1);
	}
	return \%r;
}

# fping -l per-packet line -> [target, rtt-ms | undef], or () for other lines
#   192.0.2.1  : [0], 64 bytes, 0.424 ms (0.424 avg, 0% loss)
#   192.0.2.99 : [0], timed out (NaN avg, 100% loss)
sub parse_fping_line ($l) {
	return ($1, 0 + $2) if $l =~ /\A(\S+)\s+: \[\d+\], \d+ bytes, ([\d.]+) ms\b/;
	return ($1, undef) if $l =~ /\A(\S+)\s+: \[\d+\], timed out\b/;
	return ();
}

# -- metrics over a window of records ------------------------------------------------
# { loss %, rtt ms, jitter ms, sent } ; loss undef without probes, rtt/jitter without replies
sub window_metrics (@recs) {
	my $t = record_new();
	record_merge($t, $_) for @recs;
	my %m = (sent => $t->{sent});
	return \%m unless $t->{sent};
	$m{loss} = 100 * (1 - $t->{recv} / $t->{sent});
	if ($t->{recv}) {
		$m{rtt} = $t->{sum} / $t->{recv};
		my $var = $t->{sumsq} / $t->{recv} - $m{rtt} ** 2;
		$m{jitter} = $var > 0 ? sqrt($var) : 0;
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

1;
