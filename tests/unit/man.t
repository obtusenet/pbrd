# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Obtuse Networking LLC
use v5.36;
use Test::More;
use FindBin;

# mandoc -T lint -W style (OpenBSD) flags text lines
# longer than 80 bytes outside literal displays; catch them on any host
for my $f (glob "$FindBin::Bin/../../docs/*.[58]") {
	open(my $fh, '<', $f) or die "$f: $!";
	my ($lit, @long) = (0);
	while (<$fh>) {
		chomp;
		$lit = 1 if /^\.Bd -literal/;
		$lit = 0 if /^\.Ed/;
		push @long, $. if !$lit && length > 80;
	}
	my $n = $f =~ s{.*/}{}r;
	is("@long", '', "$n: no text line over 80 bytes");
}
done_testing;
