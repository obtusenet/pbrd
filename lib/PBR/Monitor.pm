# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Monitor;
# Pure helpers for pbrd's event loop (no commands run here, so they are unit-tested):
#   PBR::Monitor::Filter  reads "route -n monitor" output and says when a message that can
#                         change a decision has arrived (link, address, route changes),
#                         and when a neighbour (ARP/ND) entry was deleted (D26)
#   PBR::Monitor::Hold    link-up hold-down per uplink (health link-up-hold)
use v5.36;

package PBR::Monitor::Filter {
	# messages that can change link state, addresses or default routes. RTM_RESOLVE/MISS,
	# RTM_PROPOSAL (dhcpleased/slaacd talking to the kernel) and friends cannot by
	# themselves; the route changes they cause arrive as RTM_ADD/DELETE/CHANGE.
	my %IFACE = map { $_ => 1 } qw(RTM_IFINFO RTM_IFANNOUNCE RTM_NEWADDR RTM_DELADDR RTM_CHGADDRATTR);
	my %ROUTE = map { $_ => 1 } qw(RTM_ADD RTM_DELETE RTM_CHANGE);

	sub new ($class) { bless { route => 0, type => '', nbr => 0 }, $class }

	# feed one line; returns a short description when it completes a relevant message, or
	# "neighbour gone ADDR" (ADDR as route prints it, fe80::1%vio1) when a neighbour entry
	# was deleted: its address follows the "sockaddrs:" line
	sub line ($self, $l) {
		if ($self->{nbr} == 2) {
			$self->{nbr} = 0;
			return $l =~ /\A\s*(\S+)/ ? "neighbour gone $1" : undef;
		}
		if ($self->{nbr} == 1 && $l =~ /\A\s*sockaddrs:/) {
			$self->{nbr} = 2;
			return undef;
		}
		if ($l =~ /\A(RTM_[A-Z_]+):(.*)\z/) {
			my ($type, $rest) = ($1, $2);
			@$self{qw(route type nbr)} = (0, $type, 0);
			my ($name) = $rest =~ /\bname (\S+?),/;
			my $what = $type . (defined $name ? " $name" : '');
			if ($IFACE{$type}) {
				my ($link) = $rest =~ /\blink: ([^,]+),/;
				return $what . (defined $link ? " link $link" : '');
			}
			# a failed request (errno != 0) changed nothing
			if ($ROUTE{$type} && $rest !~ /\berrno [1-9]/) {
				$self->{route} = $what;           # decide on its flags line
			}
			return undef;
		}
		if ($self->{route} && $l =~ /\A\s*flags:<([^>]*)>/) {
			my $what = $self->{route};
			$self->{route} = 0;
			# ARP/ND neighbour entries come and go all the time and never change a decision;
			# a deleted one is reported once its address line arrives
			if ($1 =~ /\bLLINFO\b/) {
				$self->{nbr} = 1 if $self->{type} eq 'RTM_DELETE';
				return undef;
			}
			return $what;
		}
		return undef;
	}
}

package PBR::Monitor::Hold {
	# An uplink whose link comes back is held (not eligible) for $hold seconds; it is
	# released only after the link has stayed up that long. Down takes effect at once.
	# An uplink already up when pbrd starts is not held.
	sub new ($class, $hold) { bless { hold => $hold, up_since => {}, seen => {} }, $class }

	# record link state at $now; returns the seconds of hold left (0 = not held)
	sub update ($self, $name, $link, $now) {
		my $first = !$self->{seen}{$name}++;
		if (!$link) {
			$self->{up_since}{$name} = undef;
			return 0;
		}
		if (!defined $self->{up_since}{$name}) {
			$self->{up_since}{$name} = $first ? $now - $self->{hold} : $now;
		}
		my $left = $self->{up_since}{$name} + $self->{hold} - $now;
		return $left > 0 ? $left : 0;
	}
}

1;
