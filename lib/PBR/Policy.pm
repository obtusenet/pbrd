# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Policy;
# Decide which uplinks each class uses, per address family. Pure: config + facts in,
# decision out.
#
# An uplink is usable for a family when its interface exists, the link is up and not held
# (health link-up-hold), it has a gateway for the family, and it passes every health
# "require" condition. A class takes the usable uplinks that also pass the class's own
# "require" conditions. Condition results come from pbrd ($state->{cond}{$af}{$text}:
# 1 pass, 0 fail, after down-after/up-after hysteresis); a missing result counts as pass.
#
# best-path classes (D20) choose with $ctx->{bestpath} (a PBR::BestPath) from the class's
# path metric per uplink, $ctx->{path}{class}{af}{uplink}; without them (pbrctl, no pbrd)
# they take the first uplink in order.
#
# Fallback (D19), so a class table is never empty: usable uplinks ignoring the class's
# conditions, then listed uplinks with a gateway, then all listed uplinks.
use v5.36;
use Exporter 'import';
our @EXPORT_OK = qw(eligible why_not decide failing weighted_shares);

# conditions (objects with {text}) the uplink fails for $af
sub failing ($state, $af, @conds) {
	my $r = $state->{cond}{$af} // {};
	return grep { defined $r->{$_->{text}} && !$r->{$_->{text}} } @conds;
}

# why an uplink is not usable for $af, or undef if it is
sub why_not ($state, $af, $health = []) {
	return 'no such interface' unless $state->{exists};
	return 'link down' unless $state->{link};
	return "link up, held $state->{held}s more" if $state->{held};
	return "no $af gateway" unless defined $state->{gw}{$af};
	my @f = failing($state, $af, @$health);
	return 'fails ' . join(' ', map { $_->{text} } @f) if @f;
	return undef;
}

sub eligible ($state, $af, $health = []) { !defined why_not($state, $af, $health) }

# pool weighted (D24): share of new connections per member. A listed uplink's weight goes
# to itself while it is a member, else (its table holds every member) split evenly among
# the members. Returns { uplink => fraction }
sub weighted_shares ($cfg, $c, $members) {
	my %mem = map { $_ => 1 } @$members;
	my $tot = 0;
	$tot += $cfg->{uplink}{$_}{weight} for @{$c->{uplinks}};
	my %sh = map { $_ => 0 } @$members;
	return \%sh unless @$members && $tot;
	for my $n (@{$c->{uplinks}}) {
		my $f = $cfg->{uplink}{$n}{weight} / $tot;
		if ($mem{$n}) { $sh{$n} += $f } else { $sh{$_} += $f / @$members for @$members }
	}
	return \%sh;
}

sub _shares ($cfg, $c, $m) {
	my $sh = weighted_shares($cfg, $c, $m);
	return 'weighted ' . join(' ', map { sprintf('%s %.0f%%', $_, 100 * $sh->{$_}) } @$m);
}

sub _pick ($c, $af, $ctx, @ok) {
	return [@ok] if $c->{mode} eq 'balance';
	return [$ok[0]], undef if $c->{mode} eq 'failover' || !$ctx->{bestpath};
	my ($u, $note) = $ctx->{bestpath}->pick($c, $af, \@ok, $ctx->{path}{$c->{name}}{$af} // {}, $ctx->{now});
	return [$u], $note;
}

# returns { class => { af => { members => [uplink names], reason => text } } }
# reason: the mode (or fallback), then every listed uplink left out and why
sub decide ($cfg, $states, $ctx = {}) {
	my $health = $cfg->{health}{require} // [];
	my %d;
	for my $c (@{$cfg->{classes}}) {
		for my $af (@{$c->{family}}) {
			my (@usable, @ok, @out);
			for my $u (@{$c->{uplinks}}) {
				my $w = why_not($states->{$u}, $af, $health);
				if (defined $w) { push @out, "$u: $w"; next }
				push @usable, $u;
				my @f = failing($states->{$u}, $af, @{$c->{require} // []});
				if (@f) { push @out, "$u: fails " . join(' ', map { $_->{text} } @f) }
				else    { push @ok, $u }
			}
			my ($members, $reason);
			if (@ok) {
				my ($m, $note) = _pick($c, $af, $ctx, @ok);
				($members, $reason) = ($m, $c->{mode} . (defined $note ? " $note" : ''));
			} elsif (@usable) {
				my ($m, $note) = _pick($c, $af, $ctx, @usable);
				($members, $reason) = ($m, "$c->{mode}; no uplink meets the class conditions; fallback");
			} else {
				my @gw = grep { defined $states->{$_}{gw}{$af} } @{$c->{uplinks}};
				$members = @gw ? \@gw : [@{$c->{uplinks}}];
				$reason = 'no eligible uplink; fallback';
			}
			if ($c->{pool} eq 'weighted') {   # D24: the share each member gets
				my $w = _shares($cfg, $c, $members);
				$reason =~ s/\Abalance\b/balance $w/ or $reason .= "; $w";
			}
			$reason .= '; ' . join(', ', @out) if @out;
			$d{$c->{name}}{$af} = { members => $members, reason => $reason };
		}
	}
	return \%d;
}

1;
