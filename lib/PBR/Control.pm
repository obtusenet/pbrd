# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Control;
# Runs the OpenBSD commands: reads facts (ifconfig, route) and applies a decision (handle
# routes, pf tables, the pf include). Shared by pbrctl (one shot) and pbrd (event loop).
#
#   my $c = PBR::Control->new(cfg => $cfg, conf => $path, dry => 0, verbose => 0,
#                             log => sub ($prio, $msg) { ... });
#   $c->write_include;                  # write pf include, reload pf.conf if it changed
#   my $f = $c->gather;                 # facts: { ifs, states => { uplink => state }, self }
#   $c->apply($f, $decision);           # handle routes + tables; unchanged tables skipped
#   $c->resync;                         # forget what was written: next apply writes all
use v5.36;
use Fcntl qw(O_WRONLY O_CREAT O_EXCL);
use PBR::Config qw(handle_addr nexthop_mode);
use PBR::Facts qw(parse_ifconfig parse_routes default_gateways self_addrs uplink_state);
use PBR::PF qw(t_class class_tables t_hop t_addr t_nat6 t_local generate_include @NEVER_STEER);
use PBR::States qw(parse_states parse_rules class_rules states_to_kill followup_kill);

sub new ($class, %a) {
	my $self = bless { dry => 0, verbose => 0, %a, written => {}, warned => {} }, $class;
	$self->{log} //= sub ($p, $m) { $p eq 'info' || $p eq 'debug' ? say $m : warn "$m\n" };
	return $self;
}

sub cfg ($self) { $self->{cfg} }
sub log ($self, $p, $m) { $self->{log}->($p, $m) }
sub families ($self) { grep { $self->{cfg}{nexthop}{$_} } qw(inet inet6) }
sub resync ($self) { $self->{written} = {}; $self->{warned} = {} }

# -- commands --------------------------------------------------------------------------
sub out ($self, @cmd) {   # run, return stdout; dies on failure
	open(my $fh, '-|', @cmd) or die "@cmd: $!\n";
	local $/;
	my $o = <$fh> // '';
	close $fh or die "@cmd: failed (exit " . ($? >> 8) . ")\n";
	return $o;
}

sub change ($self, @cmd) {   # state-changing command; honours dry
	if ($self->{dry}) { say "+ @cmd"; return 1 }
	$self->log('debug', "+ @cmd") if $self->{verbose};
	return system(@cmd) == 0;
}

sub table_replace ($self, $t, @addrs) {
	my $key = join(' ', sort @addrs);
	return 0 if exists $self->{written}{$t} && $self->{written}{$t} eq $key;
	if ($self->change('pfctl', '-q', '-t', $t, '-T', 'replace', @addrs)) {
		$self->{written}{$t} = $key unless $self->{dry};
	} else {
		$self->log('err', "pfctl -t $t -T replace failed");
		delete $self->{written}{$t};
	}
	return 1;
}

sub table_show ($self, $t) {
	my $o = eval { $self->out('pfctl', '-q', '-t', $t, '-T', 'show') } // '';
	return [map { s/^\s+|\s+$//gr } grep { /\S/ } split /\n/, $o];
}

# a warning is logged when it first appears, again only after it went away and came back
sub _warnings ($self, @w) {
	my %now = map { $_ => 1 } @w;
	$self->{warned}{$_} or $self->log('warning', $_) for @w;
	$self->{warned} = \%now;
}

# -- facts -----------------------------------------------------------------------------
sub gather ($self) {
	my $cfg = $self->{cfg};
	my $rt = $cfg->{rtable};
	my $ifs = parse_ifconfig($self->out('ifconfig', '-A'));
	my $gw4 = default_gateways(parse_routes($self->out('route', '-T', $rt, '-n', 'show', '-inet')));
	my $gw6 = default_gateways(parse_routes($self->out('route', '-T', $rt, '-n', 'show', '-inet6')));
	my %st = map { $_->{name} => uplink_state($_, $ifs, $gw4, $gw6) } @{$cfg->{uplinks}};
	return { ifs => $ifs, states => \%st, self => self_addrs($ifs, $rt) };
}

# current gateway of the host route for a handle, or undef. "route get" returns the best
# match, which is the default route when the handle route is missing: insist on a host
# route whose destination is the handle itself.
sub handle_route ($self, $af, $h) {
	my $o = eval { $self->out('route', '-T', $self->{cfg}{rtable}, '-n', 'get', "-$af", '-host', $h) } // '';
	my ($d2) = $o =~ /^\s*destination: (\S+)/m;
	my ($flags) = $o =~ /^\s*flags: <([^>]*)>/m;
	return undef unless defined $d2 && $d2 eq $h && ($flags // '') =~ /\bHOST\b/;
	return $o =~ /^\s*gateway: (\S+)/m ? $1 : undef;
}

# next hop for an uplink and family (D13): its handle, or its gateway (scope removed);
# undef if the uplink has no gateway for the family
sub hop ($self, $af, $u, $s) {
	return undef unless defined $s->{gw}{$af};
	return handle_addr($self->{cfg}, $af, $u->{handle}) if nexthop_mode($self->{cfg}, $af) eq 'handle';
	return $s->{gw}{$af} =~ s/%.*//r;
}

# -- apply -----------------------------------------------------------------------------
# write the pf include; if it changed, check and reload pf.conf. Returns 1 if reloaded.
sub write_include ($self) {
	my $cfg = $self->{cfg};
	my $path = $cfg->{pf_include};
	my $text = generate_include($cfg, $self->{conf});
	my $old = '';
	if (open(my $fh, '<', $path)) { local $/; $old = <$fh>; close $fh }
	return 0 if $old eq $text;
	if ($self->{dry}) { say "+ write $path"; say '+ pfctl -f /etc/pf.conf'; return 1 }
	my $tmp = "$path.tmp.$$";
	unlink $tmp;
	sysopen(my $fh, $tmp, O_WRONLY | O_CREAT | O_EXCL, 0600) or die "$tmp: $!\n";
	print $fh $text;
	close $fh or die "$tmp: $!\n";
	rename $tmp, $path or die "rename $tmp $path: $!\n";
	$self->log('info', "wrote $path");
	system('pfctl', '-nf', '/etc/pf.conf') == 0 or die "pf.conf does not load with the new $path; not reloading\n";
	$self->change('pfctl', '-f', '/etc/pf.conf') or die "pfctl -f /etc/pf.conf failed\n";
	$self->resync;                         # a reload may have recreated the tables
	$self->log('info', 'reloaded /etc/pf.conf');
	return 1;
}

# handle routes and every table, from facts $f and decision $d (PBR::Policy::decide).
# Returns { class table => [next hops written] }.
sub apply ($self, $f, $d) {
	my $cfg = $self->{cfg};
	my $st = $f->{states};
	my (@warn, %class_hops);

	# handle routes: handle -> uplink's current gateway (D13)
	for my $u (@{$cfg->{uplinks}}) {
		for my $af (grep { nexthop_mode($cfg, $_) eq 'handle' } $self->families) {
			my $h = handle_addr($cfg, $af, $u->{handle});
			my $want = $st->{$u->{name}}{gw}{$af};
			my $have = $self->handle_route($af, $h);
			(my $wb = $want // '') =~ s/%.*//;
			(my $hb = $have // '') =~ s/%.*//;
			next if defined $want && defined $have && $wb eq $hb;
			next if !defined $want && !defined $have;
			$self->change('route', '-q', '-T', $cfg->{rtable}, 'delete', "-$af", '-host', $h) if defined $have;
			if (defined $want) {
				$self->change('route', '-q', '-T', $cfg->{rtable}, 'add', "-$af", '-host', $h, $want)
				    or push @warn, "route add $h $want failed";
			}
			$self->log('info', sprintf('%s %s handle %s: %s -> %s', $u->{name}, $af, $h,
			    $have // 'none', $want // 'none'));
		}
	}

	# gateway mode: an IPv4 address reached through two uplinks is ambiguous for route-to
	for my $af (grep { nexthop_mode($cfg, $_) eq 'gateway' } $self->families) {
		my %by;
		for my $u (@{$cfg->{uplinks}}) {
			my $g = $st->{$u->{name}}{gw}{$af};
			push @{$by{$g}}, $u->{name} if defined $g;
		}
		push @warn, "uplinks @{$by{$_}} share gateway $_; route-to cannot tell them apart (D13)"
		    for grep { @{$by{$_}} > 1 } sort keys %by;
	}

	# per-uplink tables
	$self->table_replace(t_local(), @NEVER_STEER, @{$f->{self}{inet}}, @{$f->{self}{bcast}}, @{$f->{self}{inet6}});
	for my $u (@{$cfg->{uplinks}}) {
		my $s = $st->{$u->{name}};
		for my $af ($self->families) {
			# link down: empty, so pf drops firewall traffic sourced from this uplink's
			# address (local-source rules, reply-to) instead of letting route-to resolve the
			# dead gateway through another uplink's default route (foreign source, BCP38)
			my $h = $s->{link} ? $self->hop($af, $u, $s) : undef;
			$self->table_replace(t_hop($u->{name}, $af), defined $h ? $h : ());
		}
		$self->table_replace(t_addr($u->{name}, 'inet'), @{$s->{addr4}});
		$self->table_replace(t_addr($u->{name}, 'inet6'), @{$s->{addr6}});
		$self->table_replace(t_nat6($u->{name}), defined $s->{nat6} ? $s->{nat6} : ());
	}

	# class tables
	for my $c (@{$cfg->{classes}}) {
		for my $af (@{$c->{family}}) {
			my $m = $d->{$c->{name}}{$af}{members};
			my @hops = grep { defined } map { $self->hop($af, $cfg->{uplink}{$_}, $st->{$_}) } @$m;
			# fallback members may have no gateway; with handles they still give an address
			@hops = map { handle_addr($cfg, $af, $cfg->{uplink}{$_}{handle}) } @$m
			    if !@hops && nexthop_mode($cfg, $af) eq 'handle';
			push @warn, "class $c->{name} $af has no next hop; its table is empty" unless @hops;
			my %mem = map { $_ => 1 } @$m;
			for my $t (class_tables($c, $af)) {
				my ($name, $u) = @$t;
				# pool weighted: a member's own next hop; any other uplink's table holds every
				# member's, so its share of connections is spread over them (D24)
				my $own = defined $u && $mem{$u} ? $self->hop($af, $cfg->{uplink}{$u}, $st->{$u}) : undef;
				$own //= handle_addr($cfg, $af, $cfg->{uplink}{$u}{handle})
				    if defined $u && $mem{$u} && nexthop_mode($cfg, $af) eq 'handle';
				my @t = defined $own ? ($own) : @hops;
				$self->table_replace($name, @t);
				$class_hops{$name} = \@t;
			}
		}
	}
	$self->_warnings(@warn);
	return \%class_hops;
}

sub _kill_ids ($self, $ids) {
	my $n = 0;
	for my $id (@$ids) { $self->change('pfctl', '-q', '-k', 'id', '-k', $id) and $n++ }
	return $n;
}

# kill the states of the rules that route to a class table (the include's, or the admin's
# in pf.conf and its anchors) routed to any of @$hops, with the out states of the same
# flows, out states first (D22, D25). Returns (states killed, flow keys for kill_followup).
sub kill_states ($self, $table, $hops) {
	my $rules = class_rules(parse_rules($self->out('pfctl', '-a', '*', '-vvsr')), $table);
	return (0, []) unless @$rules;
	my ($ids, $flows) = states_to_kill(parse_states($self->out('pfctl', '-vvss')), $rules, $hops);
	return ($self->_kill_ids($ids), $flows);
}

# second pass for those flows: what a race left on the old next hops or NAT addresses
sub kill_followup ($self, $flows, $hops, $addrs) {
	return 0 unless @$flows;
	return $self->_kill_ids(followup_kill(parse_states($self->out('pfctl', '-vvss')), $flows, $hops, $addrs));
}

1;
