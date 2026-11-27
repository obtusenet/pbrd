# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Probe;
# Probe engines (D16). Runs the probe programs for pbrd and turns their output into one
# record per (uplink, family, target) and cycle: { sent, recv, sum, sumsq, ttl } (PBR::Health).
#
#   fping  one long-running "fping -l --print-ttl" per uplink and family, sourced from the
#          uplink's address; per-packet lines are counted into the current cycle
#   ping   one "ping -c N" (ping6 for IPv6) burst per target per cycle, -I the uplink's
#          address; the summary is added to the cycle in which the burst ends, the reply
#          lines give the TTLs (D27)
#
# The uplink's address as source makes pf's local-source rules (D12) send each probe out
# its own uplink, whatever the main routing table prefers.
#
#   my $p = PBR::Probe->new(health => $cfg->{health}, log => sub ($prio, $msg) {...});
#   $p->stop_unwanted($want);  # before the tables change: stop what must not run
#   $p->sync($want);           # after: start what is missing
#   $want = { "wan1 inet" => { src => '100.64.1.184', hop => '100.64.1.1', targets => [...] } }
#
# fping keeps one ICMP id for its lifetime, so pf keeps one state for all its probes, and
# that state keeps the route-to next hop it was created with. An fping is therefore
# restarted when its uplink's next hop (hop) changes, and started only after the tables
# are written: a probe sent before would create a state without route-to.
#   $p->handles;       # filehandles for select()
#   $p->readable($fh); # read what is there
#   my $recs = $p->tick;   # close the cycle: { key => { target => record } }; next ping bursts
#   $p->stop;
use v5.36;
use POSIX qw(WNOHANG ceil _exit);
use PBR::Health qw(record_new record_add record_merge parse_ping_summary parse_ping_ttls parse_fping_line);

sub new ($class, %a) {
	return bless { %a, want => {}, procs => {}, acc => {} }, $class;
}

sub log ($self, $p, $m) { $self->{log}->($p, $m) }

sub _spawn ($self, @cmd) {   # stdout+stderr on one pipe
	pipe(my $r, my $w) or die "pipe: $!\n";
	my $pid = fork // die "fork: $!\n";
	if (!$pid) {
		close $r;
		open STDIN, '<', '/dev/null';
		open STDOUT, '>&', $w;
		open STDERR, '>&', $w;
		{ no warnings 'exec'; exec { $cmd[0] } @cmd; }
		_exit(127);
	}
	close $w;
	return ($pid, $r);
}

sub _kill ($self, $id) {
	my $p = delete $self->{procs}{$id} or return;
	kill 'TERM', $p->{pid};
	close $p->{fh};
	waitpid $p->{pid}, 0;
}

sub _fping_cmd ($self, $w) {
	my $h = $self->{health};
	my $period = int(1000 * $h->{interval} / $h->{probes});
	$period = 20 if $period < 20;
	my $timeout = int(1000 * $h->{timeout});
	$timeout = $period if $timeout > $period;
	return ('/usr/local/sbin/fping', '-l', '--print-ttl', '-p', $period, '-t', $timeout, '-S', $w->{src}, @{$w->{targets}});
}

sub _spec ($self, $w) { join(' ', $self->_fping_cmd($w), 'via', $w->{hop} // '-') }

# stop probes that are not wanted, or wanted differently (source, targets, next hop)
sub stop_unwanted ($self, $want) {
	my $fping = $self->{health}{engine} eq 'fping';
	for my $id (keys %{$self->{procs}}) {
		my $p = $self->{procs}{$id};
		my $w = $want->{$p->{key}};
		next if $p->{kind} eq 'ping' && $w && $w->{src} eq $p->{src};   # let a burst finish
		next if $p->{kind} eq 'fping' && $fping && $w && $p->{spec} eq $self->_spec($w);
		$self->_kill($id);
	}
}

# what should be probed: { key => { src, hop, targets } }; keys absent are stopped
sub sync ($self, $want) {
	$self->{want} = $want;
	$self->stop_unwanted($want);
	return unless $self->{health}{engine} eq 'fping';
	for my $key (sort keys %$want) {
		my $w = $want->{$key};
		next unless @{$w->{targets}};
		next if grep { $_->{key} eq $key } values %{$self->{procs}};
		my @cmd = $self->_fping_cmd($w);
		my ($pid, $fh) = eval { $self->_spawn(@cmd) } or do { $self->log('err', "fping: $@"); next };
		$self->{procs}{"$key fping"} = { kind => 'fping', key => $key, pid => $pid, fh => $fh,
			buf => '', spec => $self->_spec($w), src => $w->{src} };
		$self->log('info', "probing $key from $w->{src} via " . ($w->{hop} // '-') . ": @cmd");
	}
}

sub handles ($self) { map { $_->{fh} } values %{$self->{procs}} }

sub readable ($self, $fh) {
	my ($id) = grep { $self->{procs}{$_}{fh} == $fh } keys %{$self->{procs}};
	return unless defined $id;
	my $p = $self->{procs}{$id};
	my $n = sysread($fh, $p->{buf}, 65536, length $p->{buf});
	if ($p->{kind} eq 'fping') {
		while ($p->{buf} =~ s/\A([^\n]*)\n//) {
			my ($t, $rtt, $ttl) = parse_fping_line($1);
			next unless defined $t;
			record_add($self->{acc}{$p->{key}}{$t} //= record_new(), $rtt, $ttl);
		}
	}
	return if $n;
	# EOF: a ping burst is done, or fping died (sync starts it again)
	delete $self->{procs}{$id};
	close $fh;
	waitpid $p->{pid}, 0;
	if ($p->{kind} eq 'ping') {
		my $r = parse_ping_summary($p->{buf});
		if ($r) {
			$r->{ttl} = parse_ping_ttls($p->{buf});
			record_merge($self->{acc}{$p->{key}}{$p->{target}} //= record_new(), $r);
		}
		else    { $self->log('warning', "ping $p->{target} from $p->{src}: " . ($p->{buf} =~ s/\s+/ /gr)) }
	} else {
		$self->log('warning', "fping for $p->{key} exited: " . ($p->{buf} =~ s/\s+/ /gr));
	}
}

# close the cycle; start the next ping bursts
sub tick ($self) {
	my $recs = $self->{acc};
	$self->{acc} = {};
	if ($self->{health}{engine} eq 'ping') {
		my $h = $self->{health};
		my $n = $h->{probes};
		# the burst (n gaps, then up to -w seconds for the last reply) fits in the cycle
		my $wait = ceil($h->{timeout});
		my $room = $h->{interval} > $wait ? $h->{interval} - $wait : $h->{interval};
		my $gap = sprintf '%.3f', 0.9 * $room / $n;
		$gap = '0.010' if $gap < 0.01;
		for my $key (sort keys %{$self->{want}}) {
			my $w = $self->{want}{$key};
			my ($af) = $key =~ /(inet6?)\z/;
			for my $t (@{$w->{targets}}) {
				next if $self->{procs}{"$key $t"};     # previous burst still running
				my @cmd = ($af eq 'inet6' ? '/sbin/ping6' : '/sbin/ping', '-n', '-c', $n,
				    '-i', $gap, '-w', $wait, '-I', $w->{src}, $t);
				my ($pid, $fh) = eval { $self->_spawn(@cmd) } or do { $self->log('err', "ping: $@"); next };
				$self->{procs}{"$key $t"} = { kind => 'ping', key => $key, target => $t, pid => $pid,
					fh => $fh, buf => '', src => $w->{src} };
			}
		}
	}
	return $recs;
}

sub stop ($self) { $self->_kill($_) for keys %{$self->{procs}} }

1;
