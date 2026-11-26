# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::States;
# Which pf states to kill when a class stops using a next hop (D6 "on-change kill", R2,
# D22). Pure: pfctl output in, state ids out.
#
# A steered flow has two states (OpenBSD 8.0, lab):
#   in,  created by the class's steering rule, with the route-to next hop in braces:
#     all udp 192.0.2.1:5060 {100.64.1.1} <- 10.10.0.10:59551
#   out, created on the uplink (the admin's pass out), with the NAT address if any:
#     all udp 100.64.1.184:54502 (10.10.0.10:59551) -> 192.0.2.1:5060
# Both must go: a new packet of the flow would otherwise match the old out state on the
# new uplink and leave with the old uplink's NAT address.
#
# Order and races (lab, 2026-11-26): the out state goes first. If the in state went first,
# a reply still in flight would be translated by the out state and, finding no in state,
# create a reverse state on the LAN interface ("all udp SERVER -> CLIENT", by the admin's
# "pass out on $lan") that then carries the flow without route-to. A client packet sent
# between the two kills can re-create an out state on the old uplink, so a second pass a
# moment later (followup) kills what is left of the flows.
use v5.36;
use Exporter 'import';
our @EXPORT_OK = qw(parse_states parse_rules class_rules states_to_kill followup_kill addr_of);

# pfctl -vvss -> [ { id, proto, dir => 'in'|'out', peer (client side), far (server side),
#                    hop (route-to, in states), nat (out states), rule } ]
# rule is the creating rule's key, as parse_rules makes it: "N" for rule N of the main
# ruleset, "A:N" for rule N of an anchor whose anchor rule is A ("anchor A, rule N")
sub parse_states ($text) {
	my (@s, $cur);
	for my $l (split /\n/, $text) {
		if ($l =~ /\A\S/) {   # "<if> <proto> <addresses>   <state>"
			$cur = undef;
			my ($head) = split /\s{2,}/, $l;
			my ($proto, $rest) = $head =~ /\A\S+ (\S+) (.*?)\s*\z/ or next;
			if ($rest =~ /\A(\S+) (?:\{(\S+)\} )?<- (\S+)\z/) {
				$cur = { proto => $proto, dir => 'in', far => $1, hop => $2, peer => $3 };
			} elsif ($rest =~ /\A(\S+) (?:\((\S+)\) )?-> (\S+)(?: \{(\S+)\})?\z/) {
				$cur = { proto => $proto, dir => 'out', far => $3, hop => $4 };
				if (defined $2) { @$cur{qw(nat peer)} = ($1, $2) } else { $cur->{peer} = $1 }
			}
			push @s, $cur if $cur;
			next;
		}
		next unless $cur;
		if ($l =~ /\brule (\d+)\b/) {
			my $r = 0 + $1;
			$cur->{rule} = $l =~ /\banchor (\d+), rule\b/ ? "$1:$r" : $r;
		}
		$cur->{id} = $1 if $l =~ /\bid: ([0-9a-f]+)\b/;
	}
	return [grep { defined $_->{id} } @s];
}

# pfctl -a '*' -vvsr (or -vvsr) -> { rule key => rule text }. Rules inside an anchor
# ("@A anchor ... {" ... "}") get the key "A:N", A being the number of the innermost
# anchor rule, as a state names it. With nested anchors two rules can share a key; their
# texts are kept one per line, and class_rules counts the key only if every one matches.
sub parse_rules ($text) {
	my (%r, @in);
	for my $l (split /\n/, $text) {
		if ($l =~ /\A\}\s*\z/) { pop @in; next }
		my ($n, $rule) = $l =~ /\A@(\d+) (.*)\z/ or next;
		my $k = @in ? "$in[-1]:$n" : $n;
		$r{$k} = exists $r{$k} ? "$r{$k}\n$rule" : $rule;
		push @in, $n if $rule =~ /\Aanchor\b.*\{\s*\z/;
	}
	return \%r;
}

# keys of the rules that route to the class table (the include's steering rules, or the
# admin's own rules with steer-rules off, in anchors too)
sub class_rules ($rules, $table) {
	my $re = qr/\broute-to <\Q$table\E(?::\d+)?>/;
	return [sort grep { !grep { $_ !~ $re } split /\n/, $rules->{$_} } keys %$rules];
}

# "192.0.2.1:80" -> 192.0.2.1, "3fff::1[443]" -> 3fff::1
sub addr_of ($hp) { $hp =~ s/\[\d+\]\z//r =~ s/\A(\d+\.\d+\.\d+\.\d+):\d+\z/$1/r }

sub _flow ($s) { "$s->{proto} $s->{peer} $s->{far}" }

# the in states created by rules @$rnums routed to a next hop in @$hops, and the out
# states of the same flows (same protocol, client and server).
# Returns (ids, out states first; flow keys for followup_kill)
sub states_to_kill ($states, $rnums, $hops) {
	my %rule = map { $_ => 1 } @$rnums;
	my %hop = map { $_ => 1 } @$hops;
	my @in = grep { $_->{dir} eq 'in' && defined $_->{rule} && $rule{$_->{rule}}
	    && defined $_->{hop} && $hop{$_->{hop}} } @$states;
	my %flow = map { (_flow($_) => 1) } @in;
	my @out = grep { $_->{dir} eq 'out' && $flow{_flow($_)} } @$states;
	return ([map { $_->{id} } @out, @in], [sort keys %flow]);
}

# second pass over flows @$flows: in states still routed to @$hops, out states that still
# translate to an address in @$addrs (a removed uplink's), and reverse states created on
# the LAN interface (server -> client, no route-to). Out states first.
sub followup_kill ($states, $flows, $hops, $addrs) {
	my %flow = map { $_ => 1 } @$flows;
	my %rev = map { my ($p, $c, $sv) = split / /; ("$p $sv $c" => 1) } @$flows;
	my %hop = map { $_ => 1 } @$hops;
	my %addr = map { $_ => 1 } @$addrs;
	my @out = grep {
		$_->{dir} eq 'out' && (
		    ($flow{_flow($_)} && defined $_->{nat} && $addr{addr_of($_->{nat})})
		    || ($rev{_flow($_)} && !defined $_->{hop}))
	} @$states;
	my @in = grep { $_->{dir} eq 'in' && $flow{_flow($_)} && defined $_->{hop} && $hop{$_->{hop}} } @$states;
	return [map { $_->{id} } @out, @in];
}

1;
