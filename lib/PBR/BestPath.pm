# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::BestPath;
# best-path choice per class and family (D20). Pure apart from the state it keeps.
#
# The class's uplink list is its preference order. The uplink it wants is the first one
# (in that order) whose metric is within the margin of the best metric: another uplink
# takes over only when it is better than the preferred ones by more than "margin" percent
# AND more than "min-diff". The class switches to the wanted uplink once it has been the
# wanted one for "hold" seconds; if the current uplink is no longer usable it switches at
# once. Uplinks without data are not compared; with no data at all it is the first usable.
#
#   my $bp = PBR::BestPath->new;
#   my ($uplink, $note) = $bp->pick($class, $af, [usable uplinks, in order], { uplink => value }, $now);
use v5.36;

sub new ($class) { bless { s => {} }, $class }

sub _better ($c, $x, $best) {   # is $x not within the margin of $best (lower is better)?
	my $d = $x - $best;
	return $d > $c->{min_diff}[0] && $d > $best * $c->{margin} / 100;
}

sub wanted ($c, $ok, $m) {
	my @have = grep { defined $m->{$_} } @$ok;
	return $ok->[0] unless @have;
	my ($best) = sort { $a <=> $b } map { $m->{$_} } @have;
	for my $u (@have) {
		return $u unless _better($c, $m->{$u}, $best);
	}
	return $have[0];   # not reached: the best is within its own margin
}

sub pick ($self, $c, $af, $ok, $m, $now) {
	my $k = "$c->{name} $af";
	my $s = $self->{s}{$k} //= {};
	return (undef, 'no usable uplink') unless @$ok;
	my ($want) = wanted($c, $ok, $m);
	my $fmt = sub { join(' ', map { "$_ " . (defined $m->{$_} ? sprintf('%.2f', $m->{$_}) : '-') } @$ok) };
	if (!defined $s->{cur} || !grep { $_ eq $s->{cur} } @$ok) {
		my $was = $s->{cur};
		%$s = (cur => $want);
		return ($want, defined $was ? "$was not usable; by $c->{by} " . $fmt->() : "by $c->{by} " . $fmt->());
	}
	if ($want eq $s->{cur}) {
		delete @$s{qw(want since)};
		return ($s->{cur}, "by $c->{by} " . $fmt->());
	}
	if (!defined $s->{want} || $s->{want} ne $want) { @$s{qw(want since)} = ($want, $now) }
	my $left = $s->{since} + $c->{hold} - $now;
	if ($left <= 0) {
		%$s = (cur => $want);
		return ($want, "by $c->{by} " . $fmt->() . "; held $c->{hold}s");
	}
	return ($s->{cur}, sprintf('by %s %s; %s wanted, switching in %.0fs', $c->{by}, $fmt->(), $want, $left));
}

# for pbrctl show: { "class af" => { cur, want, since } }
sub state ($self) { $self->{s} }

1;
