# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
package PBR::Config;
# pbr.conf parser and validator. See etc/pbr.conf.sample for the syntax.
use v5.36;
use Socket qw(AF_INET AF_INET6 inet_pton inet_ntop);
use PBR::Health qw(parse_cond);
use Exporter 'import';
our @EXPORT_OK = qw(parse_file parse_string handle_addr valid_addr nexthop_mode duration);

# names go into pf table names, at most 31 characters: the longest are pbr_addr4_UPLINK
# (10 + name) and pbr_w4_CLASS_NN (7 + name + 3)
my $NAME_RE = qr/\A[A-Za-z][A-Za-z0-9_]{0,20}\z/;
# interface names and groups (IFNAMSIZ 16): they go into the pf include and onto command lines
my $IF_RE   = qr/\A[a-z][a-z0-9_]{0,14}\z/;
my $TAG_RE  = qr/\A[A-Za-z0-9_.-]{1,63}\z/;
my %MODES   = map { $_ => 1 } qw(failover balance best-path);
my %POOLS   = map { $_ => 1 } qw(round-robin least-states random source-hash weighted);
my %ONCHG   = map { $_ => 1 } qw(keep kill);

sub parse_file ($path) {
	open(my $fh, '<', $path) or die "$path: $!\n";
	local $/;
	my $text = <$fh>;
	close $fh;
	return parse_string($text, $path);
}

sub parse_string ($text, $file = 'pbr.conf') {
	my @tok = _tokenize($text, $file);
	my $i = 0;
	my $stmts = _statements(\@tok, \$i, $file, 0);
	return _interpret($stmts, $file);
}

# -- lexer: WORD, '{', '}', NL --------------------------------------------------------
sub _tokenize ($text, $file) {
	my @t;
	my $line = 1;
	pos($text) = 0;
	while (pos($text) < length $text) {
		if    ($text =~ /\G[ \t\r]+/gc)    { }
		elsif ($text =~ /\G\\\n/gc)        { $line++ }
		elsif ($text =~ /\G#[^\n]*/gc)     { }
		elsif ($text =~ /\G\n/gc)          { push @t, ['NL', undef, $line++] }
		elsif ($text =~ /\G([{}])/gc)      { push @t, [$1, $1, $line] }
		elsif ($text =~ /\G"([^"\n]*)"/gc) { push @t, ['WORD', $1, $line] }
		elsif ($text =~ /\G([^\s{}#"]+)/gc) { push @t, ['WORD', $1, $line] }
		else { die "$file:$line: syntax error near '" . substr($text, pos($text), 10) . "'\n" }
	}
	push @t, ['NL', undef, $line], ['EOF', undef, $line];
	return @t;
}

# -- parser: statement = WORD+ [ '{' statement* '}' ] -------------------------------------
sub _statements ($tok, $i, $file, $depth) {
	my @out;
	while (1) {
		my $t = $tok->[$$i];
		if ($t->[0] eq 'NL') { $$i++; next }
		if ($t->[0] eq 'EOF') {
			die "$file:$t->[2]: missing '}'\n" if $depth;
			return \@out;
		}
		if ($t->[0] eq '}') {
			die "$file:$t->[2]: unexpected '}'\n" unless $depth;
			$$i++;
			return \@out;
		}
		die "$file:$t->[2]: unexpected '{'\n" if $t->[0] eq '{';
		my %s = (line => $t->[2], words => []);
		while ($tok->[$$i][0] eq 'WORD') { push @{$s{words}}, $tok->[$$i++][1] }
		if ($tok->[$$i][0] eq '{') {
			$$i++;
			$s{block} = _statements($tok, $i, $file, $depth + 1);
		}
		push @out, \%s;
	}
}

# -- semantics --------------------------------------------------------------------------
sub valid_addr ($af, $a) {
	return defined inet_pton($af eq 'inet' ? AF_INET : AF_INET6, $a);
}

sub _prefix ($af, $p, $where) {
	my ($a, $len) = $p =~ m{\A([^/]+)/(\d+)\z} or die "$where: '$p' is not a prefix\n";
	valid_addr($af, $a) or die "$where: '$a' is not an $af address\n";
	my $max = $af eq 'inet' ? 30 : 112;
	$len <= $max or die "$where: prefix /$len too long for next-hop handles (max /$max)\n";
	return [$a, $len];
}

# 'gateway' (route-to the uplink's gateway), 'handle' (route-to a next-hop handle) or undef
sub nexthop_mode ($cfg, $af) {
	my $n = $cfg->{nexthop}{$af} or return undef;
	return $n->[0] eq 'gateway' ? 'gateway' : 'handle';
}

# address of uplink handle $n inside the configured next-hop prefix for $af
sub handle_addr ($cfg, $af, $n) {
	nexthop_mode($cfg, $af) eq 'handle' or die "nexthop $af is not a handle prefix\n";
	my ($net, $len) = @{$cfg->{nexthop}{$af}};
	my $fam = $af eq 'inet' ? AF_INET : AF_INET6;
	my @w = unpack('N*', inet_pton($fam, $net));
	my $hostbits = ($af eq 'inet' ? 32 : 128) - $len;
	my $limit = $hostbits >= 31 ? 2**31 : 2**$hostbits - 1;
	die "handle $n does not fit in $net/$len\n" if $n < 1 || $n >= $limit;
	my $mask = $hostbits >= 32 ? 0 : (0xffffffff << $hostbits) & 0xffffffff;
	$w[-1] = (($w[-1] & $mask) + $n) & 0xffffffff;
	return inet_ntop($fam, pack('N*', @w));
}

# "5", "5s", "500ms", "2m" -> seconds (may be fractional); undef if malformed
sub duration ($t) {
	my ($n, $u) = $t =~ /\A(\d+(?:\.\d+)?)(ms|s|m)?\z/ or return undef;
	return $n * { ms => 0.001, s => 1, m => 60 }->{$u // 's'};
}

sub _need ($s, $n, $where, $usage) {
	my $got = @{$s->{words}} - 1;
	die "$where: usage: $usage\n" if ($n >= 0 && $got != $n) || ($n < 0 && $got < -$n);
	return @{$s->{words}}[1 .. $#{$s->{words}}];
}

sub _interpret ($stmts, $file) {
	my %cfg = (
		rtable     => 0,
		steer_on   => [],
		steer_rules => 1,
		nexthop    => {},
		pf_include => '/etc/pf.pbr.conf',
		uplinks    => [], uplink => {},
		classes    => [], class  => {},
		health     => { link_up_hold => 5, interval => 5, engine => 'ping', probes => 5,
		                timeout => 1, window => 12, down_after => 3, up_after => 5, jitter_pct => 95, require => [] },
	);
	for my $s (@$stmts) {
		my $where = "$file:$s->{line}";
		my $kw = $s->{words}[0] // die "$where: expected a keyword\n";
		die "$where: '$kw' does not take a block\n" if $s->{block} && $kw !~ /\A(uplink|class|health)\z/;
		if ($kw eq 'rtable') {
			my ($n) = _need($s, 1, $where, 'rtable <number>');
			$n =~ /\A\d+\z/ && $n <= 255 or die "$where: bad rtable '$n'\n";
			$cfg{rtable} = 0 + $n;
		} elsif ($kw eq 'steer-on') {
			my @i = _need($s, -1, $where, 'steer-on <interface> ...');
			/$IF_RE/ or die "$where: bad interface name '$_'\n" for @i;
			push @{$cfg{steer_on}}, @i;
		} elsif ($kw eq 'steer-rules') {
			my ($v) = _need($s, 1, $where, 'steer-rules on|off');
			$v =~ /\A(on|off)\z/ or die "$where: steer-rules takes on or off\n";
			$cfg{steer_rules} = $v eq 'on' ? 1 : 0;
			$cfg{steer_rules_line} = $s->{line};
		} elsif ($kw eq 'nexthop') {
			my ($af, $p) = _need($s, 2, $where, 'nexthop inet gateway | nexthop inet|inet6 <prefix>');
			$af =~ /\Ainet6?\z/ or die "$where: address family must be inet or inet6\n";
			if ($p eq 'gateway') {
				$af eq 'inet' or die "$where: IPv6 gateways are link-local and route-to cannot use them; give a handle prefix\n";
				$cfg{nexthop}{$af} = ['gateway'];
			} else {
				$cfg{nexthop}{$af} = _prefix($af, $p, $where);
			}
		} elsif ($kw eq 'pf-include') {
			($cfg{pf_include}) = _need($s, 1, $where, 'pf-include <path>');
			$cfg{pf_include} =~ m{\A/[\w./-]+\z} && $cfg{pf_include} !~ m{(?:\A|/)\.\.(?:/|\z)}
			    or die "$where: pf-include must be an absolute path\n";
		} elsif ($kw eq 'uplink') {
			_uplink(\%cfg, $s, $where, $file);
		} elsif ($kw eq 'class') {
			_class(\%cfg, $s, $where, $file);
		} elsif ($kw eq 'health') {
			_health(\%cfg, $s, $where, $file);
		} else {
			die "$where: unknown keyword '$kw'\n";
		}
	}
	_validate(\%cfg, $file);
	return \%cfg;
}

sub _uplink ($cfg, $s, $where, $file) {
	my ($name) = _need($s, 1, $where, 'uplink <name> { ... }');
	$name =~ $NAME_RE or die "$where: bad uplink name '$name' (A-Z, a-z, 0-9, _; max 21)\n";
	die "$where: duplicate uplink '$name'\n" if $cfg->{uplink}{$name};
	$s->{block} or die "$where: uplink $name needs a { ... } block\n";
	my %u = (name => $name, line => $s->{line}, weight => 1, probe => [],
		handle => scalar(@{$cfg->{uplinks}}) + 1);
	for my $b (@{$s->{block}}) {
		my $w = "$file:$b->{line}";
		my $kw = $b->{words}[0];
		die "$w: unexpected block\n" if $b->{block};
		if ($kw eq 'interface') {
			($u{interface}) = _need($b, 1, $w, 'interface <name>');
			$u{interface} =~ $IF_RE or die "$w: bad interface name '$u{interface}'\n";
		} elsif ($kw eq 'handle') {
			my ($n) = _need($b, 1, $w, 'handle <number>');
			$n =~ /\A[1-9]\d*\z/ or die "$w: bad handle '$n'\n";
			$u{handle} = 0 + $n;
		} elsif ($kw eq 'weight') {
			my ($n) = _need($b, 1, $w, 'weight <1-65535>');
			$n =~ /\A\d+\z/ && $n >= 1 && $n <= 65535 or die "$w: bad weight '$n'\n";
			$u{weight} = 0 + $n;
		} elsif ($kw eq 'capacity') {
			my ($c) = _need($b, 1, $w, 'capacity <bits/s>[K|M|G]');
			my ($n, $m) = $c =~ /\A(\d+)([KMG]?)\z/ or die "$w: bad capacity '$c'\n";
			$u{capacity} = $n * {'' => 1, K => 1e3, M => 1e6, G => 1e9}->{$m};
		} elsif ($kw eq 'probe') {
			for my $a (_need($b, -1, $w, 'probe <address> ...')) {
				valid_addr('inet', $a) || valid_addr('inet6', $a)
				    or die "$w: probe target '$a' is not an address\n";
				push @{$u{probe}}, $a;
			}
		} else {
			die "$w: unknown uplink keyword '$kw'\n";
		}
	}
	$u{interface} or die "$where: uplink $name has no interface\n";
	push @{$cfg->{uplinks}}, \%u;
	$cfg->{uplink}{$name} = \%u;
}

sub _class ($cfg, $s, $where, $file) {
	my ($name) = _need($s, 1, $where, 'class <name> { ... }');
	$name =~ $NAME_RE or die "$where: bad class name '$name' (A-Z, a-z, 0-9, _; max 21)\n";
	die "$where: duplicate class '$name'\n" if $cfg->{class}{$name};
	$s->{block} or die "$where: class $name needs a { ... } block\n";
	my %c = (name => $name, line => $s->{line}, tag => $name, family => [qw(inet inet6)],
		uplinks => [], mode => 'failover', pool => 'round-robin', sticky => 0,
		on_change => 'keep', require => [], probe => [], by => 'rtt', margin => 10,
		min_diff => undef, hold => 30, given => {});
	for my $b (@{$s->{block}}) {
		my $w = "$file:$b->{line}";
		my $kw = $b->{words}[0];
		die "$w: unexpected block\n" if $b->{block};
		$c{given}{$kw} //= $b->{line};
		if ($kw eq 'tag') {
			($c{tag}) = _need($b, 1, $w, 'tag <pf tag>');
			$c{tag} =~ $TAG_RE or die "$w: bad tag '$c{tag}'\n";
		} elsif ($kw eq 'family') {
			my @f = _need($b, -1, $w, 'family inet|inet6 ...');
			/\Ainet6?\z/ or die "$w: bad family '$_'\n" for @f;
			my %seen;
			$c{family} = [grep { !$seen{$_}++ } @f];
		} elsif ($kw eq 'uplinks') {
			$c{uplinks} = [_need($b, -1, $w, 'uplinks <uplink> ...')];
		} elsif ($kw eq 'mode') {
			($c{mode}) = _need($b, 1, $w, 'mode failover|balance|best-path');
			$MODES{$c{mode}} or die "$w: unknown mode '$c{mode}'\n";
		} elsif ($kw eq 'pool') {
			my @p = _need($b, -1, $w, 'pool round-robin|least-states|random|source-hash [sticky-address] | weighted');
			$POOLS{$p[0]} or die "$w: unknown pool type '$p[0]'\n";
			$c{pool} = $p[0];
			if (@p > 1) {
				@p == 2 && $p[1] eq 'sticky-address' or die "$w: pool takes only 'sticky-address' after the type\n";
				$p[0] ne 'weighted' or die "$w: pool weighted cannot be sticky (each connection is drawn at random)\n";
				$c{sticky} = 1;
			}
		} elsif ($kw eq 'require') {
			push @{$c{require}}, _conds($b, $w);
		} elsif ($kw eq 'probe') {
			for my $a (_need($b, -1, $w, 'probe <address> ...')) {
				valid_addr('inet', $a) || valid_addr('inet6', $a)
				    or die "$w: probe target '$a' is not an address\n";
				push @{$c{probe}}, $a;
			}
		} elsif ($kw eq 'by') {
			($c{by}) = _need($b, 1, $w, 'by rtt|jitter|loss');
			$c{by} =~ /\A(rtt|jitter|loss)\z/ or die "$w: by must be rtt, jitter or loss\n";
		} elsif ($kw eq 'margin') {
			my ($v) = _need($b, 1, $w, 'margin <percent>%');
			$v =~ /\A(\d+(?:\.\d+)?)%\z/ or die "$w: margin is a percentage, e.g. 20%\n";
			$c{margin} = 0 + $1;
		} elsif ($kw eq 'min-diff') {
			my ($v) = _need($b, 1, $w, 'min-diff <value>ms|s|%');
			my ($n, $u) = $v =~ /\A(\d+(?:\.\d+)?)(ms|s|%)\z/ or die "$w: bad min-diff '$v' (e.g. 5ms, or 1% for by loss)\n";
			$c{min_diff} = [$u eq 's' ? $n * 1000 : 0 + $n, $u eq '%' ? '%' : 'ms'];
		} elsif ($kw eq 'hold') {
			my ($v) = _need($b, 1, $w, 'hold <duration>');
			$c{hold} = duration($v) // die "$w: bad duration '$v'\n";
		} elsif ($kw eq 'on-change') {
			($c{on_change}) = _need($b, 1, $w, 'on-change keep|kill');
			$ONCHG{$c{on_change}} or die "$w: on-change must be keep or kill\n";
		} else {
			die "$w: unknown class keyword '$kw'\n";
		}
	}
	if ($c{mode} eq 'best-path') {
		my $unit = $c{by} eq 'loss' ? '%' : 'ms';
		$c{min_diff} //= [$c{by} eq 'loss' ? 1 : 5, $unit];
		$c{min_diff}[1] eq $unit or die "$where: class $name: min-diff for by $c{by} is in $unit\n";
	} elsif (@{$c{probe}}) {
		die "$where: class $name: probe targets are used only by mode best-path\n";
	}
	push @{$cfg->{classes}}, \%c;
	$cfg->{class}{$name} = \%c;
}

sub _conds ($b, $w) {
	my @c;
	for my $t (_need($b, -1, $w, 'require <condition> ...')) {
		my $c = eval { parse_cond($t) } or die "$w: $@";
		push @c, $c;
	}
	return @c;
}

# health { link-up-hold <d>  interval <d>  engine ping|fping  probes <n>  timeout <d>
#          window <cycles>  down-after <cycles>  up-after <cycles>  jitter-percentile <p>
#          require <cond> ... }
sub _health ($cfg, $s, $where, $file) {
	_need($s, 0, $where, 'health { ... }');
	$s->{block} or die "$where: health needs a { ... } block\n";
	my %dur = ('link-up-hold' => ['link_up_hold', 0], interval => ['interval', 1],
		timeout => ['timeout', 0.1]);
	my %cnt = (probes => ['probes', 1, 100], window => ['window', 1, 1000],
		'down-after' => ['down_after', 1, 1000], 'up-after' => ['up_after', 1, 1000]);
	my $h = $cfg->{health};
	for my $b (@{$s->{block}}) {
		my $w = "$file:$b->{line}";
		my $kw = $b->{words}[0];
		die "$w: unexpected block\n" if $b->{block};
		if (my $k = $dur{$kw}) {
			my ($v) = _need($b, 1, $w, "$kw <duration>");
			my $d = duration($v) // die "$w: bad duration '$v' (e.g. 5, 5s, 500ms, 2m)\n";
			$d >= $k->[1] or die "$w: $kw must be at least $k->[1]s\n";
			$h->{$k->[0]} = $d;
		} elsif ($k = $cnt{$kw}) {
			my ($v) = _need($b, 1, $w, "$kw <number>");
			$v =~ /\A\d+\z/ && $v >= $k->[1] && $v <= $k->[2] or die "$w: $kw must be $k->[1]-$k->[2]\n";
			$h->{$k->[0]} = 0 + $v;
		} elsif ($kw eq 'jitter-percentile') {   # D28
			my ($v) = _need($b, 1, $w, 'jitter-percentile <50-100>');
			$v =~ /\A\d+(?:\.\d+)?\z/ && $v >= 50 && $v <= 100 or die "$w: jitter-percentile must be 50-100 (e.g. 95, 99.5)\n";
			$h->{jitter_pct} = 0 + $v;
		} elsif ($kw eq 'engine') {
			($h->{engine}) = _need($b, 1, $w, 'engine ping|fping');
			$h->{engine} =~ /\A(ping|fping)\z/ or die "$w: engine must be ping or fping\n";
		} elsif ($kw eq 'require') {
			push @{$h->{require}}, _conds($b, $w);
		} else {
			die "$w: unknown health keyword '$kw'\n";
		}
	}
}

sub _validate ($cfg, $file) {
	$cfg->{nexthop}{inet} //= ['gateway'];      # D13: IPv4 default
	if ($cfg->{steer_rules}) {
		@{$cfg->{steer_on}} or die "$file: no 'steer-on' interface\n";
	} else {
		# D25: the admin's own pass rules route-to the class tables; what only shapes
		# the generated steering rules would have no effect
		my $w = "$file:$cfg->{steer_rules_line}";
		@{$cfg->{steer_on}} and die "$w: steer-on has no effect with steer-rules off\n";
		for my $c (@{$cfg->{classes}}) {
			my $at = sub ($l) { "$file:$l: class $c->{name}: " };
			if (my $l = $c->{given}{pool}) {
				die $at->($l) . "pool weighted needs pbrd's steering rules (steer-rules on)\n"
				    if $c->{pool} eq 'weighted';
				die $at->($l) . "'pool' has no effect with steer-rules off; give the pool in your pf.conf rule\n";
			}
			my $l = $c->{given}{tag};
			die $at->($l) . "'tag' has no effect with steer-rules off; your pf.conf rules pick the class\n" if $l;
		}
	}
	@{$cfg->{uplinks}} or die "$file: no uplink defined\n";
	@{$cfg->{classes}} or die "$file: no class defined\n";
	my (%if, %h, %tag);
	for my $u (@{$cfg->{uplinks}}) {
		my $w = "$file:$u->{line}";
		die "$w: interface $u->{interface} used by two uplinks\n" if $if{$u->{interface}}++;
		die "$w: handle $u->{handle} used by two uplinks\n" if $h{$u->{handle}}++;
		grep { $_ eq $u->{interface} } @{$cfg->{steer_on}}
		    and die "$w: $u->{interface} is both an uplink and a steer-on interface\n";
	}
	for my $c (@{$cfg->{classes}}) {
		my $w = "$file:$c->{line}";
		@{$c->{uplinks}} or die "$w: class $c->{name} has no uplinks\n";
		my %seen;
		for my $n (@{$c->{uplinks}}) {
			$cfg->{uplink}{$n} or die "$w: class $c->{name}: unknown uplink '$n'\n";
			die "$w: class $c->{name}: uplink '$n' listed twice\n" if $seen{$n}++;
		}
		die "$w: class $c->{name}: pool weighted needs mode balance\n"
		    if $c->{pool} eq 'weighted' && $c->{mode} ne 'balance';
		die "$w: class $c->{name}: pool weighted takes at most 99 uplinks\n"
		    if $c->{pool} eq 'weighted' && @{$c->{uplinks}} > 99;
		die "$w: tag '$c->{tag}' used by classes $tag{$c->{tag}} and $c->{name}\n"
		    if $tag{$c->{tag}} && $cfg->{steer_rules};
		$tag{$c->{tag}} = $c->{name};
		for my $af (@{$c->{family}}) {
			$cfg->{nexthop}{$af} or die "$w: class $c->{name} uses $af but there is no 'nexthop $af' prefix\n";
		}
	}
	# conditions need their facts: probe metrics need probe targets of the family on every
	# uplink they apply to, util needs a capacity
	my $h = $cfg->{health};
	$h->{timeout} <= $h->{interval} or die "$file: health timeout must not exceed interval\n";
	my $need = sub ($conds, $ups, $fams, $what) {
		for my $c (@$conds) {
			for my $n (@$ups) {
				my $u = $cfg->{uplink}{$n};
				if ($c->{kind} eq 'probe') {
					for my $af (@$fams) {
						grep { valid_addr($af, $_) } @{$u->{probe}}
						    or die "$file:$u->{line}: $what requires $c->{text} but uplink $n has no $af probe target\n";
					}
				} elsif ($c->{metric} eq 'util') {
					$u->{capacity} or die "$file:$u->{line}: $what requires $c->{text} but uplink $n has no capacity\n";
				}
			}
		}
	};
	my @fams = grep { $cfg->{nexthop}{$_} } qw(inet inet6);
	$need->($h->{require}, [map { $_->{name} } @{$cfg->{uplinks}}], \@fams, 'health');
	$need->($_->{require}, $_->{uplinks}, $_->{family}, "class $_->{name}") for @{$cfg->{classes}};
	for my $c (grep { $_->{mode} eq 'best-path' } @{$cfg->{classes}}) {
		for my $af (@{$c->{family}}) {
			grep { valid_addr($af, $_) } @{$c->{probe}}
			    or die "$file:$c->{line}: class $c->{name} is best-path but has no $af probe target\n";
		}
	}

	for my $af (keys %{$cfg->{nexthop}}) {
		next unless nexthop_mode($cfg, $af) eq 'handle';
		handle_addr($cfg, $af, $_->{handle}) for @{$cfg->{uplinks}};   # dies if it doesn't fit
	}
}

1;
